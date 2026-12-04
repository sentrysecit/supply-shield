"""Reescritura de URLs de archivos para que apunten al proxy.

El índice que sirve Supply-Shield no puede entregar los enlaces originales de
``files.pythonhosted.org``: el cliente debe descargar a través del proxy. Un enlace
que el proxy no sabe servir no se entrega tal cual, se quita del índice. Cada
enlace se reescribe a ``{base}/pypi/packages/sha256/<hash>/<ruta>`` conservando el
fragmento ``#sha256=`` (lo que pip lee para ``--require-hashes``). El hash viaja en
la ruta y no en una query porque pip y uv piden la metadata PEP 658 añadiendo
``.metadata`` al final de la URL sin fragmento: con una query quedaría
``?sha256=<hash>.metadata`` y el proxy no podría resolverla.
"""

from urllib.parse import urlsplit

from supply_shield.proxy.pypi.models import DistributionFile

FILES_HOST = "files.pythonhosted.org"
DEFAULT_FILES_BASE_URL = f"https://{FILES_HOST}"
PREFIX = "/pypi"
_PACKAGES = "packages/"
HASHED_SEGMENT = "sha256"
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin_key(url: str) -> tuple[str, str, int] | None:
    """Devuelve ``(esquema, host, puerto)`` normalizados, o ``None`` si no es un origen válido."""
    parts = urlsplit(url)
    if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    effective_port = _DEFAULT_PORTS[parts.scheme] if port is None else port
    return parts.scheme, parts.hostname.lower(), effective_port


def _relative_package_path(url: str, files_base_url: str) -> str | None:
    """Devuelve la ruta ``packages/...`` relativa a ``files_base_url``, o ``None`` si no encaja."""
    expected = _origin_key(files_base_url)
    actual = _origin_key(url)
    if expected is None or actual != expected:
        return None
    base_path = urlsplit(files_base_url).path.rstrip("/")
    actual_path = urlsplit(url).path
    if base_path:
        prefix = f"{base_path}/"
        if not actual_path.startswith(prefix):
            return None
        relative = actual_path[len(prefix) :]
    else:
        relative = actual_path.lstrip("/")
    if not relative.startswith(_PACKAGES):
        return None
    return relative


def is_proxyable_file_url(url: str, files_base_url: str = DEFAULT_FILES_BASE_URL) -> bool:
    """Indica si la URL apunta a un artefacto que el proxy puede reenviar.

    Solo se aceptan URLs cuyo origen (esquema, host y puerto) coincide con
    ``files_base_url`` (por defecto ``https://files.pythonhosted.org``) y cuya
    ruta bajo esa base empieza por ``/packages/``, que es lo único que sirven
    ``/pypi/packages/...``.
    """
    return _relative_package_path(url, files_base_url) is not None


def proxy_file_url(
    base_url: str,
    file: DistributionFile,
    files_base_url: str = DEFAULT_FILES_BASE_URL,
) -> str | None:
    """Reescribe la URL de ``file`` para que pase por el proxy.

    ``base_url`` es el host del proxy sin prefijo (``SUPPLY_SHIELD_PROXY_BASE_URL``).
    Devuelve ``None`` si el proxy no puede servir esa URL: el archivo se quita del
    índice en vez de entregar un enlace con el que el cliente se saltaría el
    firewall. Si el archivo trae SHA-256, va en la ruta para que el proxy lo
    verifique al reenviar, y también como fragmento ``#sha256=`` para pip.
    """
    path = _relative_package_path(file.url, files_base_url)
    if path is None:
        return None
    root = f"{base_url.rstrip('/')}{PREFIX}"
    if not file.sha256:
        return f"{root}/{path}"
    rest = path.removeprefix(_PACKAGES)
    return f"{root}/{_PACKAGES}{HASHED_SEGMENT}/{file.sha256}/{rest}#sha256={file.sha256}"


def upstream_file_url(path: str, files_base_url: str = DEFAULT_FILES_BASE_URL) -> str:
    """Reconstruye la URL upstream de un artefacto a partir de su ruta."""
    return f"{files_base_url.rstrip('/')}/{path.lstrip('/')}"
