"""Servidor OSV sintético para el entorno E2E de ataque controlado (D2-3).

Responde ``POST /v1/querybatch`` y ``GET /v1/vulns/<id>`` solo para los paquetes
cebo de vulnerabilidad crítica y malware conocido, manteniendo las pruebas E2E
100 % offline y deterministas sin depender de ``api.osv.dev``.
"""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlsplit

_ADVISORIES: dict[str, dict[str, Any]] = {
    "GHSA-e2e0-vuln-0001": {
        "id": "GHSA-e2e0-vuln-0001",
        "aliases": ["CVE-2026-99001"],
        "summary": "Synthetic critical vulnerability in npm bait package e2e-vuln-bait",
        "details": "Controlled E2E bait advisory affecting e2e-vuln-bait < 2.0.0.",
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "e2e-vuln-bait"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": ["1.0.0"],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/GHSA-e2e0-vuln-0001"}],
    },
    "GHSA-e2e0-vuln-0002": {
        "id": "GHSA-e2e0-vuln-0002",
        "aliases": ["CVE-2026-99002"],
        "summary": "Synthetic critical vulnerability in PyPI bait package e2e-vuln-bait",
        "details": "Controlled E2E bait advisory affecting e2e-vuln-bait < 2.0.0.",
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "e2e-vuln-bait"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": ["1.0.0"],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/GHSA-e2e0-vuln-0002"}],
    },
    "MAL-2026-99001": {
        "id": "MAL-2026-99001",
        "summary": "Synthetic known malware in npm bait package e2e-malware-bait",
        "details": "Controlled E2E bait malware advisory affecting all versions.",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "e2e-malware-bait"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                "versions": ["1.0.0"],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/MAL-2026-99001"}],
    },
    "MAL-2026-99002": {
        "id": "MAL-2026-99002",
        "summary": "Synthetic known malware in PyPI bait package e2e-malware-bait",
        "details": "Controlled E2E bait malware advisory affecting all versions.",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "e2e-malware-bait"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "versions": ["1.0.0"],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/MAL-2026-99002"}],
    },
}


def _matching_ids(ecosystem: str, name: str, version: str | None) -> list[dict[str, str]]:
    """Devuelve los ids de avisos que coinciden con el ecosistema, nombre y versión."""
    eco = ecosystem.casefold()
    pkg = name.casefold()
    matches: list[dict[str, str]] = []
    for advisory_id, document in _ADVISORIES.items():
        for affected in document.get("affected", []):
            target = affected.get("package", {})
            if target.get("ecosystem", "").casefold() != eco:
                continue
            if target.get("name", "").casefold() != pkg:
                continue
            versions = affected.get("versions", [])
            if version is None or version in versions:
                matches.append({"id": advisory_id})
                break
    return matches


class _MockOsvHandler(BaseHTTPRequestHandler):
    """Manejador HTTP mínimo compatible con ``supply_shield.analyzers.vulnerabilities.client``."""

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path.startswith("/v1/vulns/"):
            advisory_id = unquote(path.removeprefix("/v1/vulns/"))
            document = _ADVISORIES.get(advisory_id)
            if document is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "advisory not found"})
                return
            self._send_json(HTTPStatus.OK, document)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path != "/v1/querybatch":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        payload = json.loads(raw.decode("utf-8"))
        queries = payload.get("queries", [])
        results: list[dict[str, Any]] = []
        for query in queries:
            package = query.get("package", {})
            ecosystem = str(package.get("ecosystem", ""))
            name = str(package.get("name", ""))
            raw_version = query.get("version")
            version = str(raw_version) if isinstance(raw_version, str) else None
            vulns = _matching_ids(ecosystem, name, version)
            results.append({"vulns": vulns} if vulns else {})
        self._send_json(HTTPStatus.OK, {"results": results})

    def _send_json(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        """Silencia el log por petición para no ensuciar la salida del contenedor."""


def main() -> None:
    """Arranca el servidor HTTP del mock OSV en ``0.0.0.0:8090``."""
    host = os.environ.get("MOCK_OSV_HOST", "0.0.0.0")  # noqa: S104
    port = int(os.environ.get("MOCK_OSV_PORT", "8090"))
    server = ThreadingHTTPServer((host, port), _MockOsvHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
