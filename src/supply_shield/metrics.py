"""Métricas de Prometheus del proxy, la caché y las decisiones."""

import re
from typing import Literal

import structlog
from prometheus_client import Counter, Histogram

RejectionReason = Literal[
    "invalid_name", "path_traversal", "ssrf", "too_large", "timeout", "rate_limited"
]
_LOGGED_VALUE_CHARS = 100
_logger = structlog.get_logger(__name__)

_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

HTTP_REQUEST_DURATION = Histogram(
    "supply_shield_http_request_duration_seconds",
    "Latencia de las peticiones HTTP por ruta y ecosistema.",
    labelnames=("route", "ecosystem"),
    buckets=_DURATION_BUCKETS,
)
FINDINGS = Counter(
    "supply_shield_findings",
    "Hallazgos clasificados por regla y modo.",
    labelnames=("rule", "mode"),
)
DECISIONS = Counter(
    "supply_shield_decisions",
    "Decisiones servidas por acción.",
    labelnames=("action",),
)
CACHE_LOOKUPS = Counter(
    "supply_shield_cache_lookups",
    "Consultas a la caché por tipo y resultado.",
    labelnames=("kind", "result"),
)
REJECTED_REQUESTS = Counter(
    "supply_shield_rejected_requests",
    "Peticiones rechazadas por la protección del proxy, por motivo.",
    labelnames=("reason",),
)
UPSTREAM_ERRORS = Counter(
    "supply_shield_upstream_errors",
    "Errores al hablar con un registro upstream.",
    labelnames=("error", "host"),
)


def observe_request(route: str, ecosystem: str, seconds: float) -> None:
    """Anota la latencia de una petición ya terminada."""
    HTTP_REQUEST_DURATION.labels(route=route, ecosystem=ecosystem).observe(seconds)


def record_finding(rule: str, mode: str) -> None:
    """Cuenta un hallazgo ya clasificado, o el modo de falla de un detector."""
    FINDINGS.labels(rule=rule, mode=mode).inc()


def record_decision(action: str) -> None:
    """Cuenta una decisión servida a quien pidió el paquete."""
    DECISIONS.labels(action=action).inc()


def record_cache_lookup(kind: str, result: str) -> None:
    """Cuenta un acierto o un fallo de caché."""
    CACHE_LOOKUPS.labels(kind=kind, result=result).inc()


def record_upstream_error(error: BaseException, host: str | None) -> None:
    """Cuenta un fallo del registro. Un host raro queda como ``other``."""
    label = host if host is not None and _HOST.fullmatch(host) else "other"
    UPSTREAM_ERRORS.labels(error=type(error).__name__, host=label).inc()


def record_rejection(
    reason: RejectionReason, *, value: str | None = None, **fields: str | None
) -> None:
    """Cuenta un rechazo y emite ``proxy.rejected``.

    ``value`` es la entrada recibida: se registra escapada (``repr``) y truncada para
    que no pueda inyectar líneas ni secuencias de terminal en el log. El proyecto va
    en ``fields``, nunca el token; la métrica solo lleva ``reason``.
    """
    REJECTED_REQUESTS.labels(reason=reason).inc()
    if value is not None:
        fields["value"] = repr(value[:_LOGGED_VALUE_CHARS])
    _logger.warning("proxy.rejected", reason=reason, **fields)


def ecosystem_for_path(path: str) -> str:
    """Ecosistema de una ruta: npm, pypi, o api para el resto del servicio."""
    if path.startswith("/npm"):
        return "npm"
    if path.startswith("/pypi"):
        return "pypi"
    return "api"
