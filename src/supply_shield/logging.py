"""Configuración de registro estructurado sobre structlog."""

import logging
import re
import sys
import uuid

import structlog
from structlog.typing import EventDict, Processor

from supply_shield.config import Settings

# Un id que llega del cliente solo se reutiliza si no puede romper el log:
# corto, sin espacios ni saltos de línea.
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SENSITIVE_KEYS = frozenset({"token", "authorization", "password", "secret", "api_key"})
_SENSITIVE_SUFFIXES = ("_token", "_password", "_secret", "_api_key")
_CREDENTIAL = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_URL_USERINFO = re.compile(r"(?<=://)[^/@\s]+@")
_REDACTED = "[redacted]"


def bind_request_id(request_id: str | None = None) -> str:
    """Fija el id de la petición en el contexto de logs y devuelve el que quedó.

    Uno que no cumple el formato se descarta y se genera otro. Limpia el
    contexto anterior para que una petición no herede el id de la previa.
    """
    chosen = request_id if request_id is not None and _REQUEST_ID.fullmatch(request_id) else None
    if chosen is None:
        chosen = uuid.uuid4().hex
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(request_id=chosen)
    return chosen


def clear_request_context() -> None:
    """Quita el id de petición para que no se cuele en el trabajo siguiente."""
    structlog.contextvars.clear_contextvars()


def redact_secrets(_logger: object, _method: str, event: EventDict) -> EventDict:
    """Sustituye tokens y secretos, también anidados y dentro de trazas."""
    return {key: _scrub_field(key, value) for key, value in event.items()}


def _scrub_field(key: object, value: object) -> object:
    if isinstance(key, str) and _is_sensitive(key):
        return _REDACTED
    return _scrub(value)


def _scrub(value: object) -> object:
    if isinstance(value, str):
        without_credentials = _CREDENTIAL.sub(
            lambda match: f"{match.group(1)} {_REDACTED}",
            value,
        )
        return _URL_USERINFO.sub(f"{_REDACTED}@", without_credentials)
    if isinstance(value, dict):
        return {item_key: _scrub_field(item_key, item) for item_key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub(item) for item in value)
    return value


def _is_sensitive(key: str) -> bool:
    """Nombre completo o sufijo. ``token_id`` es un identificador, no un secreto."""
    lowered = key.lower().replace("-", "_")
    return lowered in _SENSITIVE_KEYS or lowered.endswith(_SENSITIVE_SUFFIXES)


class _StderrLogger:
    """Escribe en el stderr de este momento.

    Guardar el archivo al configurar lo deja cerrado cuando un test sustituye
    stderr, y el log siguiente revienta.
    """

    def msg(self, message: str) -> None:
        """Escribe ``message`` en el stderr vigente."""
        sys.stderr.write(message + "\n")
        sys.stderr.flush()

    log = debug = info = warning = error = critical = failure = fatal = msg


class _StderrLoggerFactory:
    """Fábrica de loggers que siempre escriben en stderr."""

    def __call__(self, *_args: object) -> _StderrLogger:
        return _StderrLogger()


def configure_logging(settings: Settings) -> None:
    """Configura structlog: JSON en producción y consola legible en desarrollo.

    Los logs van a stderr para no mezclarse con la salida del CLI.
    """
    processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    if settings.environment == "production":
        processors += [
            structlog.processors.dict_tracebacks,
            redact_secrets,
            structlog.processors.JSONRenderer(),
        ]
    else:
        processors += [
            structlog.processors.format_exc_info,
            redact_secrets,
            structlog.dev.ConsoleRenderer(),
        ]

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.getLevelNamesMapping()[settings.log_level]
        ),
        logger_factory=_StderrLoggerFactory(),
        cache_logger_on_first_use=True,
    )
