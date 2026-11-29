"""Vulnerabilidades y malware conocido desde OSV.dev."""

import httpx

from supply_shield.analyzers.vulnerabilities.analyzer import VulnerabilityAnalyzer
from supply_shield.analyzers.vulnerabilities.client import OsvAdvisory, OsvClient, OsvError
from supply_shield.analyzers.vulnerabilities.malware import MalwareAnalyzer
from supply_shield.analyzers.vulnerabilities.severity import (
    score_to_severity,
    severity_from_advisory,
)
from supply_shield.config import Settings

__all__ = [
    "MalwareAnalyzer",
    "OsvAdvisory",
    "OsvClient",
    "OsvError",
    "VulnerabilityAnalyzer",
    "build_osv_analyzers",
    "score_to_severity",
    "severity_from_advisory",
]


def build_osv_analyzers(
    http: httpx.AsyncClient,
    settings: Settings,
) -> tuple[VulnerabilityAnalyzer, MalwareAnalyzer]:
    """Arma los dos detectores de OSV sobre un mismo cliente.

    Comparten la consulta: una evaluación no pide el mismo paquete dos veces.
    """
    client = OsvClient(http, settings)
    return VulnerabilityAnalyzer(client), MalwareAnalyzer(client)
