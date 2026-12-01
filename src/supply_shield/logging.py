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
_SENSITIVE_KEY = ("token", "authorization", "password", "secret", "api_key")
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
    """Sustituye tokens y secretos para que ningún log los conserve."""
    redacted: EventDict = {}
    for key, value in event.items():
        sensitive_key = isinstance(key, str) and _is_sensitive(key)
        sensitive_value = isinstance(value, str) and _is_credential(value)
        if sensitive_key or sensitive_value:
            redacted[key] = _REDACTED
        else:
            redacted[key] = value
    return redacted


def _is_sensitive(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(part in lowered for part in _SENSITIVE_KEY)


def _is_credential(value: str) -> bool:
    return value.startswith("Bearer ") or value.startswith("Basic ")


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
        redact_secrets,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    if settings.environment == "production":
        processors += [structlog.processors.dict_tracebacks, structlog.processors.JSONRenderer()]
    else:
        processors.append(structlog.dev.ConsoleRenderer())

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.getLevelNamesMapping()[settings.log_level]
        ),
        logger_factory=_StderrLoggerFactory(),
        cache_logger_on_first_use=True,
    )
