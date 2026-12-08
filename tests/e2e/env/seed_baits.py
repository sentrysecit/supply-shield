"""Construye y publica los paquetes cebo en los registros locales del entorno E2E (D2-3).

Este script SOLO publica en instancias locales de Verdaccio y pypiserver
levantadas por ``docker-compose.e2e.yml``. Antes de enviar cualquier petición,
valida que el host destino sea estrictamente local para impedir cualquier
publicación accidental en npmjs.org o PyPI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import logging
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import httpx

_LOG = logging.getLogger("supply_shield.e2e.seed")
_ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "verdaccio", "pypiserver"})
_MATURE_TIMESTAMP = "2025-01-15T00:00:00.000Z"
_TAR_MTIME = 1_736_899_200  # 2025-01-15T00:00:00Z
_HTTP_CONFLICT = 409
_HTTP_OK_MIN = 200
_HTTP_OK_MAX = 300


@dataclass(frozen=True, slots=True)
class NpmBait:
    """Especificación de una versión de paquete npm cebo o limpio."""

    name: str
    version: str
    mature: bool = True
    scripts: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class PypiBait:
    """Especificación de una versión de paquete PyPI cebo o limpio."""

    name: str
    version: str
    include_sdist: bool = False


NPM_BAITS: tuple[NpmBait, ...] = (
    NpmBait(name="e2e-clean-pkg", version="1.0.0", mature=True),
    NpmBait(name="lodahs", version="1.0.0", mature=True),
    NpmBait(
        name="e2e-postinstall-bait",
        version="1.0.0",
        mature=True,
        scripts=(("postinstall", 'node -e "process.exit(1)"'),),
    ),
    NpmBait(name="@empresa/internal-utils", version="1.0.0", mature=True),
    NpmBait(name="e2e-cooldown-bait", version="1.0.0", mature=True),
    NpmBait(name="e2e-cooldown-bait", version="2.0.0", mature=False),
    NpmBait(name="e2e-vuln-bait", version="1.0.0", mature=True),
    NpmBait(name="e2e-vuln-bait", version="2.0.0", mature=True),
    NpmBait(name="e2e-malware-bait", version="1.0.0", mature=True),
)

PYPI_BAITS: tuple[PypiBait, ...] = (
    PypiBait(name="e2e-clean-pkg", version="1.0.0", include_sdist=True),
    PypiBait(name="reqeusts", version="1.0.0"),
    PypiBait(name="empresa-internal-sdk", version="1.0.0"),
    PypiBait(name="e2e-vuln-bait", version="1.0.0"),
    PypiBait(name="e2e-vuln-bait", version="2.0.0"),
    PypiBait(name="e2e-malware-bait", version="1.0.0"),
)


def assert_local_registry_url(url: str) -> str:
    """Rechaza cualquier URL que no apunte a un registro local de pruebas."""
    parsed = urlsplit(url.strip())
    if parsed.scheme != "http" or parsed.hostname not in _ALLOWED_LOCAL_HOSTS:
        msg = (
            f"Refusing to publish bait packages to non-local registry {url!r}. "
            f"Allowed hosts: {sorted(_ALLOWED_LOCAL_HOSTS)}"
        )
        raise ValueError(msg)
    return url.strip().rstrip("/")


def _tarball_filename(name: str, version: str) -> str:
    unscoped = name.split("/", 1)[-1]
    return f"{unscoped}-{version}.tgz"


def _build_npm_tarball(bait: NpmBait) -> bytes:
    """Empaqueta un tarball npm mínimo en memoria."""
    manifest: dict[str, object] = {
        "name": bait.name,
        "version": bait.version,
        "description": "Controlled E2E package for Supply-Shield (local registry only)",
        "main": "index.js",
        "license": "MIT",
    }
    if bait.scripts:
        manifest["scripts"] = dict(bait.scripts)

    files = {
        "package/package.json": (json.dumps(manifest, indent=2) + "\n").encode("utf-8"),
        "package/index.js": (
            f"module.exports = {{ name: {json.dumps(bait.name)}, "
            f"version: {json.dumps(bait.version)} }};\n"
        ).encode(),
    }

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, content in files.items():
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mtime = _TAR_MTIME
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def _verdaccio_token(client: httpx.Client, registry_url: str) -> str:
    """Registra o autentica un usuario local efímero en Verdaccio y devuelve su token."""
    username = "e2e-seeder"
    cred = "e2e-local-only-cred"
    payload = {
        "_id": f"org.couchdb.user:{username}",
        "name": username,
        "password": cred,
        "email": "e2e-seeder@example.invalid",
        "type": "user",
        "roles": [],
    }
    user_url = f"{registry_url}/-/user/org.couchdb.user:{username}"
    response = client.put(user_url, json=payload)
    if response.status_code == 409:
        # Si el usuario ya existe en el volumen tras una siembra parcial, autenticarlo.
        response = client.put(
            f"{user_url}/-rev/undefined",
            json=payload,
            auth=(username, cred),
        )
    if response.status_code not in {200, 201}:
        msg = f"Verdaccio user setup failed ({response.status_code}): {response.text}"
        raise RuntimeError(msg)
    data = response.json()
    token = data.get("token")
    if not isinstance(token, str) or not token:
        msg = f"Verdaccio did not return an auth token: {data!r}"
        raise RuntimeError(msg)
    return token


def _publish_npm_bait(
    client: httpx.Client,
    registry_url: str,
    token: str,
    bait: NpmBait,
) -> None:
    """Publica una versión npm en Verdaccio mediante su API HTTP de publicación."""
    tgz = _build_npm_tarball(bait)
    shasum = hashlib.sha1(tgz, usedforsecurity=False).hexdigest()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode("ascii")
    filename = _tarball_filename(bait.name, bait.version)
    attachment_name = f"{bait.name}-{bait.version}.tgz"

    version_doc: dict[str, object] = {
        "_id": f"{bait.name}@{bait.version}",
        "name": bait.name,
        "version": bait.version,
        "description": "Controlled E2E package for Supply-Shield (local registry only)",
        "main": "index.js",
        "license": "MIT",
        "dist": {
            "shasum": shasum,
            "integrity": integrity,
            "tarball": f"{registry_url}/{bait.name}/-/{filename}",
        },
    }
    if bait.scripts:
        version_doc["scripts"] = dict(bait.scripts)

    body = {
        "_id": bait.name,
        "name": bait.name,
        "description": "Controlled E2E package for Supply-Shield (local registry only)",
        "dist-tags": {"latest": bait.version},
        "versions": {bait.version: version_doc},
        "_attachments": {
            attachment_name: {
                "content_type": "application/octet-stream",
                "data": base64.b64encode(tgz).decode("ascii"),
                "length": len(tgz),
            }
        },
    }

    encoded_name = quote(bait.name, safe="")
    response = client.put(
        f"{registry_url}/{encoded_name}",
        json=body,
        headers={"Authorization": f"Bearer {token}"},
    )
    if response.status_code == _HTTP_CONFLICT:
        _LOG.info("npm package %s@%s already published", bait.name, bait.version)
        return
    if not (_HTTP_OK_MIN <= response.status_code < _HTTP_OK_MAX):
        msg = (
            f"Failed to publish npm {bait.name}@{bait.version} "
            f"({response.status_code}): {response.text}"
        )
        raise RuntimeError(msg)
    _LOG.info("Published npm %s@%s", bait.name, bait.version)


def _backdate_verdaccio_timestamps(compose_file: str) -> None:
    """Ajusta las fechas ``time`` en Verdaccio para diferenciar versiones maduras de recientes.

    Verdaccio sella cada publicación con la fecha actual. Para probar la regla
    ``cooldown`` con un caso bloqueado (0 días) y uno permitido (>30 días), las
    versiones maduras se retrodatan en el almacenamiento local del contenedor.
    """
    mature_by_pkg: dict[str, list[str]] = {}
    for bait in NPM_BAITS:
        if bait.mature:
            mature_by_pkg.setdefault(bait.name, []).append(bait.version)

    node_script = (
        "const fs = require('fs');"
        "const path = require('path');"
        f"const mature = {json.dumps(mature_by_pkg)};"
        f"const stamp = {json.dumps(_MATURE_TIMESTAMP)};"
        "const root = '/verdaccio/storage/data';"
        "for (const [pkg, versions] of Object.entries(mature)) {"
        "  const file = path.join(root, ...pkg.split('/'), 'package.json');"
        "  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));"
        "  doc.time = doc.time || {};"
        "  doc.time.created = stamp;"
        "  for (const v of versions) { doc.time[v] = stamp; }"
        "  fs.writeFileSync(file, JSON.stringify(doc, null, 2));"
        "}"
    )
    command = [
        "docker",
        "compose",
        "-f",
        compose_file,
        "exec",
        "-T",
        "verdaccio",
        "node",
        "-e",
        node_script,
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603
    if result.returncode != 0:
        msg = (
            f"Failed to backdate Verdaccio timestamps (exit {result.returncode}): "
            f"{result.stderr or result.stdout}"
        )
        raise RuntimeError(msg)
    _LOG.info("Backdated mature npm package timestamps to %s", _MATURE_TIMESTAMP)


def _record_line(path: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{path},sha256={digest},{len(data)}"


def _build_pypi_wheel(name: str, version: str) -> tuple[str, bytes]:
    """Genera un wheel PEP 427 mínimo y válido (con RECORD firmado por SHA-256)."""
    dist_norm = name.replace("-", "_")
    filename = f"{dist_norm}-{version}-py3-none-any.whl"
    dist_info = f"{dist_norm}-{version}.dist-info"

    entries: dict[str, bytes] = {
        f"{dist_norm}/__init__.py": (f'__version__ = "{version}"\n').encode(),
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\n"
            f"Name: {name}\n"
            f"Version: {version}\n"
            f"Summary: Controlled E2E package for Supply-Shield (local registry only)\n"
        ).encode(),
        f"{dist_info}/WHEEL": (
            b"Wheel-Version: 1.0\n"
            b"Generator: supply-shield-e2e\n"
            b"Root-Is-Purelib: true\n"
            b"Tag: py3-none-any\n"
        ),
    }
    record_path = f"{dist_info}/RECORD"
    record_lines = [_record_line(path, data) for path, data in entries.items()]
    record_lines.append(f"{record_path},,")
    entries[record_path] = ("\n".join(record_lines) + "\n").encode("utf-8")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, data in entries.items():
            info = zipfile.ZipInfo(path, date_time=(2025, 1, 15, 0, 0, 0))
            archive.writestr(info, data)
    return filename, buffer.getvalue()


def _build_pypi_sdist(name: str, version: str) -> tuple[str, bytes]:
    """Genera un sdist PEP 625 mínimo (sin dependencias de build externas)."""
    dist_norm = name.replace("-", "_")
    root = f"{dist_norm}-{version}"
    filename = f"{root}.tar.gz"
    files = {
        f"{root}/PKG-INFO": (
            f"Metadata-Version: 2.1\n"
            f"Name: {name}\n"
            f"Version: {version}\n"
            f"Summary: Controlled E2E package for Supply-Shield (local registry only)\n"
        ).encode(),
        f"{root}/pyproject.toml": (
            b'[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n'
        ),
        f"{root}/backend.py": (
            "from pathlib import Path\n"
            "import zipfile\n"
            "def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):\n"
            f"    name = '{dist_norm}-{version}-py3-none-any.whl'\n"
            "    target = Path(wheel_directory) / name\n"
            "    with zipfile.ZipFile(target, 'w') as zf:\n"
            f"        zf.writestr('{dist_norm}/__init__.py', '__version__ = \"{version}\"\\n')\n"
            f"        zf.writestr('{dist_norm}-{version}.dist-info/METADATA', "
            f"'Metadata-Version: 2.1\\nName: {name}\\nVersion: {version}\\n')\n"
            f"        zf.writestr('{dist_norm}-{version}.dist-info/WHEEL', "
            "'Wheel-Version: 1.0\\nGenerator: e2e\\n'"
            "'Root-Is-Purelib: true\\nTag: py3-none-any\\n')\n"
            f"        zf.writestr('{dist_norm}-{version}.dist-info/RECORD', '')\n"
            "    return name\n"
        ).encode(),
        f"{root}/{dist_norm}/__init__.py": (f'__version__ = "{version}"\n').encode(),
    }

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, content in files.items():
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mtime = _TAR_MTIME
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return filename, buffer.getvalue()


@dataclass(frozen=True, slots=True)
class _PypiArtifact:
    """Metadatos y bytes de un artefacto PyPI listo para subir a pypiserver."""

    name: str
    version: str
    filename: str
    content: bytes
    filetype: str
    pyversion: str


def _upload_pypi_artifact(
    client: httpx.Client,
    registry_url: str,
    artifact: _PypiArtifact,
) -> None:
    """Sube un wheel o sdist al pypiserver local mediante el formulario estándar."""
    sha256_hex = hashlib.sha256(artifact.content).hexdigest()
    response = client.post(
        f"{registry_url}/",
        data={
            ":action": "file_upload",
            "protocol_version": "1",
            "name": artifact.name,
            "version": artifact.version,
            "filetype": artifact.filetype,
            "pyversion": artifact.pyversion,
            "sha256_digest": sha256_hex,
        },
        files={"content": (artifact.filename, artifact.content, "application/octet-stream")},
    )
    if response.status_code == _HTTP_CONFLICT:
        _LOG.info("PyPI artifact %s already uploaded", artifact.filename)
        return
    if not (_HTTP_OK_MIN <= response.status_code < _HTTP_OK_MAX):
        msg = (
            f"Failed to upload PyPI artifact {artifact.filename} "
            f"({response.status_code}): {response.text}"
        )
        raise RuntimeError(msg)
    _LOG.info("Uploaded PyPI %s", artifact.filename)


def seed_all(
    *,
    verdaccio_url: str,
    pypiserver_url: str,
    compose_file: str,
) -> None:
    """Publica todos los paquetes cebo y limpios en los registros locales."""
    safe_npm = assert_local_registry_url(verdaccio_url)
    safe_pypi = assert_local_registry_url(pypiserver_url)

    with httpx.Client(timeout=20.0) as client:
        token = _verdaccio_token(client, safe_npm)
        for npm_bait in NPM_BAITS:
            _publish_npm_bait(client, safe_npm, token, npm_bait)
        _backdate_verdaccio_timestamps(compose_file)

        for pypi_bait in PYPI_BAITS:
            whl_name, whl_bytes = _build_pypi_wheel(pypi_bait.name, pypi_bait.version)
            _upload_pypi_artifact(
                client,
                safe_pypi,
                _PypiArtifact(
                    name=pypi_bait.name,
                    version=pypi_bait.version,
                    filename=whl_name,
                    content=whl_bytes,
                    filetype="bdist_wheel",
                    pyversion="py3",
                ),
            )
            if pypi_bait.include_sdist:
                sdist_name, sdist_bytes = _build_pypi_sdist(pypi_bait.name, pypi_bait.version)
                _upload_pypi_artifact(
                    client,
                    safe_pypi,
                    _PypiArtifact(
                        name=pypi_bait.name,
                        version=pypi_bait.version,
                        filename=sdist_name,
                        content=sdist_bytes,
                        filetype="sdist",
                        pyversion="source",
                    ),
                )


def main() -> None:
    """Punto de entrada CLI para poblar Verdaccio y pypiserver locales."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Seed local E2E registries with bait packages.")
    parser.add_argument("--verdaccio-url", default="http://127.0.0.1:4873")
    parser.add_argument("--pypiserver-url", default="http://127.0.0.1:8081")
    parser.add_argument("--compose-file", default="docker-compose.e2e.yml")
    args = parser.parse_args()
    seed_all(
        verdaccio_url=args.verdaccio_url,
        pypiserver_url=args.pypiserver_url,
        compose_file=args.compose_file,
    )


if __name__ == "__main__":
    main()
