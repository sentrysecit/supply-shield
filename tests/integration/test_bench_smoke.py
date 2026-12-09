"""Humo del bench contra el stack de compose y los registros reales (D1-5: S57-S59).

Necesitan ``docker compose up`` y un token de proyecto en ``LOCUST_PROJECT_TOKEN``;
sin ellos se saltan. Corren con ``make test-integration``.
"""

import base64
import csv
import hashlib
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

import run
import scenarios
from scenarios import Ecosystem, Package, artifact_url, load_lockfile, metadata_url, request_headers

pytestmark = pytest.mark.integration

PROXY = "http://localhost:8000"
LOCKFILE = load_lockfile(run.LOCKFILE)


@pytest.fixture
def token() -> str:
    value = os.environ.get(run.TOKEN_ENV, "")
    if not value:
        pytest.skip(f"falta {run.TOKEN_ENV}")
    try:
        httpx.get(f"{PROXY}/readyz", timeout=2).raise_for_status()
    except httpx.HTTPError:
        pytest.skip("el stack de compose no está levantado")
    return value


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(timeout=60, follow_redirects=True) as client:
        yield client


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
def test_locust_smoke_against_proxy(tmp_path: Path, token: str, ecosystem: Ecosystem) -> None:
    """S57: 5 s, 1 usuario, proxy → fila ``install:<eco>`` sin fallos."""
    item = run.Run(ecosystem, "proxy", "warm", 1, 1)
    command = run.locust_command(item, 5, tmp_path, PROXY)
    subprocess.run(  # noqa: S603 - argumentos fijos, sin shell
        command, env=run.locust_env(item, {**os.environ}), check=True, timeout=120
    )
    stats = scenarios_stats(tmp_path / f"{item.prefix}_stats.csv", ecosystem)
    assert stats["install"] > 0
    assert stats["failed"] == 0


def scenarios_stats(path: Path, ecosystem: str) -> dict[str, int]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = {row["Name"]: int(row["Request Count"]) for row in csv.DictReader(handle)}
    return {
        "install": rows.get(f"install:{ecosystem}", 0),
        "failed": rows.get(f"install:{ecosystem}:failed", 0),
    }


def _get(http: httpx.Client, url: str, package: Package, token: str | None) -> httpx.Response:
    response = http.get(url, headers=request_headers(package.ecosystem, token))
    response.raise_for_status()
    return response


def test_npm_tarball_integrity_through_proxy(http: httpx.Client, token: str) -> None:
    """S58: el SHA-512 del tarball servido por el proxy es el ``dist.integrity`` upstream."""
    package = LOCKFILE["npm"][0]
    upstream = _get(http, metadata_url(package, None), package, None).json()
    integrity = upstream["versions"][package.version]["dist"]["integrity"]
    proxied_url = metadata_url(package, PROXY)
    proxied = _get(http, proxied_url, package, token)
    tarball = artifact_url(package, proxied.content, proxied_url, PROXY)
    body = _get(http, tarball, package, token).content
    digest = base64.b64encode(hashlib.sha512(body).digest()).decode()
    assert integrity == f"sha512-{digest}"


def test_pypi_wheel_integrity_through_proxy(http: httpx.Client, token: str) -> None:
    """S58: el SHA-256 de la wheel servida por el proxy es el del índice de pypi.org."""
    package = LOCKFILE["pypi"][0]
    direct_url = metadata_url(package, None)
    direct = _get(http, direct_url, package, None)
    filename = artifact_url(package, direct.content, direct_url, None).rsplit("/", 1)[-1]
    files = {item["filename"]: item for item in direct.json()["files"]}
    expected = files[filename]["hashes"]["sha256"]
    proxied_url = metadata_url(package, PROXY)
    proxied = _get(http, proxied_url, package, token)
    wheel = artifact_url(package, proxied.content, proxied_url, PROXY)
    assert hashlib.sha256(_get(http, wheel, package, token).content).hexdigest() == expected


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
def test_direct_install_never_touches_proxy(http: httpx.Client, ecosystem: Ecosystem) -> None:
    """S59: direct va solo a los registros públicos y sin ``Authorization``."""
    seen: list[tuple[str, dict[str, str]]] = []

    def fetch(url: str, name: str, headers: dict[str, str]) -> httpx.Response:
        seen.append((url, headers))
        return http.get(url, headers=headers)

    result = scenarios.install(LOCKFILE[ecosystem], fetch, None, None)
    assert result.ok, result.error
    assert all("localhost" not in url and "127.0.0.1" not in url for url, _ in seen)
    assert all("Authorization" not in headers for _, headers in seen)
