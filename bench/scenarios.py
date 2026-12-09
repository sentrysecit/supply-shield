"""Qué instala el bench y cómo: lockfile, URLs y una instalación simulada (D1-5, RF-1/RF-2).

Funciones puras: no importan Locust ni abren conexiones. ``install`` recibe la función
que hace cada GET, así que Locust, httpx o una prueba ponen la red.
"""

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, get_args
from urllib.parse import quote, urljoin, urlsplit

from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

Ecosystem = Literal["npm", "pypi"]
ECOSYSTEMS: tuple[Ecosystem, ...] = get_args(Ecosystem)
DIRECT_BASE: dict[Ecosystem, str] = {
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org",
}
UPSTREAM_ARTIFACT_HOSTS = frozenset({"registry.npmjs.org", "files.pythonhosted.org"})
MAX_PACKAGES = 10  # RNF-2: lockfile pequeño.
USER_AGENT = "supply-shield-bench/1.0"
# Mismos encabezados en direct y en proxy (H10); solo cambia ``Authorization``.
ACCEPT: dict[Ecosystem, str] = {
    "npm": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
    "pypi": "application/vnd.pypi.simple.v1+json",
}

_NPM_NAME = re.compile(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*")
_NPM_VERSION = re.compile(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
_PYPI_NAME = re.compile(r"[A-Z0-9]([A-Z0-9._-]*[A-Z0-9])?", re.IGNORECASE)
_TOKEN = re.compile(r"[\x21-\x7e]+")  # Visible ASCII: sin espacios ni saltos de línea.
_ERROR_TYPES = ("application/json", "text/html")


class ArtifactNotFoundError(LookupError):
    """La metadata no trae un artefacto para la versión fijada (falta o está bloqueada)."""


class ProxyRewriteError(ValueError):
    """El proxy devolvió una URL de artefacto que no apunta a él mismo (H6)."""


@dataclass(frozen=True)
class Package:
    """Un paquete fijado del lockfile."""

    ecosystem: Ecosystem
    name: str
    version: str

    def __post_init__(self) -> None:
        pattern = _NPM_NAME if self.ecosystem == "npm" else _PYPI_NAME
        if not pattern.fullmatch(self.name):
            msg = f"{self.ecosystem} package {self.name!r}: invalid name"
            raise ValueError(msg)
        if not _is_exact(self.ecosystem, self.version):
            msg = f"{self.ecosystem} package {self.name!r}: version {self.version!r} is not exact"
            raise ValueError(msg)

    @property
    def spec(self) -> str:
        """``nombre@versión``, para mensajes de error."""
        return f"{self.name}@{self.version}"

    @property
    def normalized_name(self) -> str:
        """Nombre normalizado (PEP 503 en PyPI; npm ya es en minúsculas)."""
        return canonicalize_name(self.name) if self.ecosystem == "pypi" else self.name


def _is_exact(ecosystem: Ecosystem, version: object) -> bool:
    if not isinstance(version, str):
        return False
    if ecosystem == "npm":
        return bool(_NPM_VERSION.fullmatch(version))
    try:
        Version(version)
    except InvalidVersion:
        return False
    return True


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            msg = f"{key!r}: duplicate entry"
            raise ValueError(msg)
        result[key] = value
    return result


def load_lockfile(path: Path) -> dict[Ecosystem, tuple[Package, ...]]:
    """Lee y valida ``packages.json``; cualquier error lo rechaza entero."""
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        msg = f"{path.name}: remove the UTF-8 BOM"
        raise ValueError(msg)
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as error:
        msg = f"{path.name}: invalid JSON ({error.msg})"
        raise ValueError(msg) from error
    if not isinstance(document, dict):
        msg = f"{path.name}: expected an object per ecosystem"
        raise ValueError(msg)
    unknown = set(document) - set(ECOSYSTEMS)
    if unknown:
        msg = f"{sorted(unknown)}: unknown ecosystem"
        raise ValueError(msg)
    return {ecosystem: _packages(ecosystem, document.get(ecosystem)) for ecosystem in ECOSYSTEMS}


def _packages(ecosystem: Ecosystem, entries: object) -> tuple[Package, ...]:
    if not isinstance(entries, dict) or not entries:
        msg = f"{ecosystem}: expected a non-empty object of name -> version"
        raise ValueError(msg)
    if len(entries) > MAX_PACKAGES:
        msg = f"{ecosystem}: at most {MAX_PACKAGES} packages"
        raise ValueError(msg)
    packages: list[Package] = []
    seen: set[str] = set()
    for name, version in entries.items():
        if not _is_exact(ecosystem, version):
            msg = f"{ecosystem} package {name!r}: version {version!r} is not exact"
            raise ValueError(msg)
        package = Package(ecosystem, name, str(version))
        if package.normalized_name in seen:
            msg = f"{ecosystem} package {name!r}: duplicate entry"
            raise ValueError(msg)
        seen.add(package.normalized_name)
        packages.append(package)
    return tuple(packages)


def metadata_url(package: Package, proxy: str | None) -> str:
    """URL de la metadata: el registro público si ``proxy`` es ``None``, si no el proxy."""
    if package.ecosystem == "npm":
        root = f"{proxy.rstrip('/')}/npm" if proxy else DIRECT_BASE["npm"]
        return f"{root}/{quote(package.name, safe='@').lower()}"
    root = f"{proxy.rstrip('/')}/pypi" if proxy else DIRECT_BASE["pypi"]
    # Con barra final: sin ella pypi.org responde 301 y solo direct la pagaría.
    return f"{root}/simple/{package.normalized_name}/"


def artifact_url(package: Package, metadata: bytes, url: str, proxy: str | None) -> str:
    """Extrae de la metadata la URL del artefacto de la versión fijada.

    Con ``proxy``, la URL debe apuntar al mismo proxy: si no, el bench mediría otra cosa.
    """
    try:
        document = json.loads(metadata)
    except ValueError:
        document = None
    if package.ecosystem == "npm":
        found = _npm_tarball(document, package.version)
    else:
        found = _pypi_wheel(document, package)
    if found is None:
        raise ArtifactNotFoundError(package.spec)
    resolved = urljoin(url, found).split("#", 1)[0]
    if proxy is not None:
        _check_proxy_host(resolved, proxy)
    return resolved


def _npm_tarball(document: object, version: str) -> str | None:
    if not isinstance(document, dict):
        return None
    versions = document.get("versions")
    entry = versions.get(version) if isinstance(versions, dict) else None
    dist = entry.get("dist") if isinstance(entry, dict) else None
    tarball = dist.get("tarball") if isinstance(dist, dict) else None
    return tarball if isinstance(tarball, str) and tarball else None


def _pypi_wheel(document: object, package: Package) -> str | None:
    files = document.get("files") if isinstance(document, dict) else None
    if not isinstance(files, list):
        return None
    wanted = Version(package.version)
    candidates: list[tuple[bool, str]] = []
    for item in files:
        if not isinstance(item, dict) or item.get("yanked"):
            continue
        filename, href = item.get("filename"), item.get("url")
        if not (isinstance(filename, str) and isinstance(href, str)):
            continue
        try:
            name, version, _build, tags = parse_wheel_filename(filename)
        except InvalidWheelFilename:
            continue  # sdist u otro formato: el bench mide la wheel.
        if name == package.normalized_name and version == wanted:
            pure = any(tag.platform == "any" for tag in tags)
            candidates.append((not pure, href))
    return min(candidates)[1] if candidates else None


def _check_proxy_host(url: str, proxy: str) -> None:
    found, expected = urlsplit(url), urlsplit(proxy)
    if found.hostname in UPSTREAM_ARTIFACT_HOSTS:
        msg = f"el proxy no reescribió la URL del artefacto ({found.hostname})"
        raise ProxyRewriteError(msg)
    if (found.scheme, found.netloc) != (expected.scheme, expected.netloc):
        msg = f"proxy_base_url no coincide con --target: {found.netloc} != {expected.netloc}"
        raise ProxyRewriteError(msg)


def request_headers(ecosystem: Ecosystem, token: str | None) -> dict[str, str]:
    """Encabezados de cada petición; ``Authorization`` solo con token (destino proxy)."""
    headers = {"Accept": ACCEPT[ecosystem], "Accept-Encoding": "gzip", "User-Agent": USER_AGENT}
    if token is None:
        return headers
    if not _TOKEN.fullmatch(token):
        msg = "invalid project token: empty or with whitespace"
        raise ValueError(msg)
    return {**headers, "Authorization": f"Bearer {token}"}


class Response(Protocol):
    """Lo que ``install`` necesita de una respuesta HTTP (requests o httpx)."""

    @property
    def status_code(self) -> int: ...

    @property
    def content(self) -> bytes | None:
        """``None`` cuando la conexión falló (Locust devuelve estado 0 sin cuerpo)."""
        ...

    @property
    def headers(self) -> Mapping[str, str]: ...


Fetch = Callable[[str, str, dict[str, str]], Response]


@dataclass(frozen=True)
class InstallResult:
    """Resultado de una instalación completa del lockfile de un ecosistema."""

    ok: bool
    elapsed_ms: float
    error: str | None


class _StepError(Exception):
    """Un paso de la instalación no devolvió lo esperado."""


def _download(fetch: Fetch, url: str, name: str, headers: dict[str, str]) -> tuple[Response, bytes]:
    response = fetch(url, name, headers)
    body = response.content or b""
    if response.status_code != 200 or not body:  # noqa: PLR2004 - solo 200 cuenta
        msg = f"HTTP {response.status_code} con {len(body)} bytes en {name}"
        raise _StepError(msg)
    return response, body


def _check_artifact(response: Response, body: bytes) -> None:
    content_type = response.headers.get("Content-Type", "")
    if content_type.startswith(_ERROR_TYPES):
        msg = f"el artefacto llegó como {content_type}"
        raise _StepError(msg)
    length = response.headers.get("Content-Length")
    # Con Content-Encoding el cliente ya descomprimió: la longitud no es comparable.
    compressed = "Content-Encoding" in response.headers
    if length and not compressed and int(length) != len(body):
        msg = f"cuerpo incompleto: {len(body)} de {length} bytes (Content-Length)"
        raise _StepError(msg)


def install(
    packages: Sequence[Package],
    fetch: Fetch,
    proxy: str | None,
    token: str | None,
    *,
    clock: Callable[[], float] = time.perf_counter,
) -> InstallResult:
    """Instala el lockfile como un cliente: metadata y artefacto de cada paquete, en orden.

    Lee cada cuerpo entero y lo descarta (el bench no guarda ni toca artefactos). Se detiene
    en el primer paso fallido; el error nombra el paquete y nunca incluye encabezados.
    """
    start = clock()
    for package in packages:
        headers = request_headers(package.ecosystem, token)
        url = metadata_url(package, proxy)
        try:
            _, metadata = _download(fetch, url, f"{package.ecosystem}:metadata", headers)
            artifact = artifact_url(package, metadata, url, proxy)
            response, body = _download(fetch, artifact, f"{package.ecosystem}:artifact", headers)
            _check_artifact(response, body)
        except (_StepError, LookupError, ValueError) as error:
            return InstallResult(False, (clock() - start) * 1000, f"{package.spec}: {error}")
    return InstallResult(True, (clock() - start) * 1000, None)


def event_name(ecosystem: Ecosystem, *, ok: bool) -> str:
    """Nombre del evento de Locust: los fallos van en otra fila (H1), fuera de los percentiles."""
    return f"install:{ecosystem}" if ok else f"install:{ecosystem}:failed"
