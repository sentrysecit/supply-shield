"""Validación por lista blanca de las entradas del proxy (D1-4, ADR 0017).

Única fuente de las reglas de forma de nombres de paquete, rutas de artefacto PyPI y
filenames de tarball npm. El valor que llega es el que el servidor ASGI decodificó una
sola vez; aquí nada vuelve a decodificar, así que un ``%`` restante es un rechazo.
La longitud se comprueba antes de la regex para que una entrada gigante no cueste.
No conoce FastAPI: lanza ``ValueError`` y la ruta decide el status.
"""

import re

from supply_shield.core.enums import Ecosystem
from supply_shield.core.naming import normalize_package_name

# npm: solo caracteres que ``encodeURIComponent`` deja igual, sin empezar por punto ni
# guion bajo. Se aceptan mayúsculas y ~'!()* por paquetes antiguos (p. ej. JSONStream).
_NPM_PART = r"[A-Za-z0-9~!'()*-][A-Za-z0-9._~!'()*-]*"
_NPM_NAME = re.compile(rf"(?:@{_NPM_PART}/)?{_NPM_PART}")
_NPM_MAX_LENGTH = 214

# PyPI: nombre de la PEP 508 antes de normalizar (PEP 503).
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_PYPI_MAX_LENGTH = 214

# Ruta bajo files.pythonhosted.org/packages/: segmentos sin punto inicial ni %, \, @, :.
_SEGMENT = r"[A-Za-z0-9_+~!-][A-Za-z0-9._+~!-]*"
_ARTIFACT_PATH = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT})*")
_ARTIFACT_PATH_MAX_LENGTH = 1024

# La versión empieza por dígito: así ``foo-bar-1.0.0.tgz`` no pasa como tarball de ``foo``.
_TARBALL_VERSION = r"[0-9][A-Za-z0-9.+-]{0,127}"


def validate_package_name(ecosystem: Ecosystem, name: str) -> str:
    """Devuelve el nombre que se usará upstream o lanza ``ValueError``.

    npm lo devuelve tal cual (el registro distingue mayúsculas en paquetes antiguos);
    PyPI lo devuelve normalizado según la PEP 503.
    """
    if ecosystem is Ecosystem.NPM:
        if len(name) <= _NPM_MAX_LENGTH and _NPM_NAME.fullmatch(name):
            return name
    elif len(name) <= _PYPI_MAX_LENGTH and _PYPI_NAME.fullmatch(name):
        return normalize_package_name(ecosystem, name)
    msg = f"invalid {ecosystem.value} package name"
    raise ValueError(msg)


def validate_artifact_path(path: str) -> str:
    """Devuelve ``path`` si es una ruta de artefacto PyPI segura o lanza ``ValueError``.

    Rechaza ``..``, ``.``, segmentos vacíos, barra invertida, ``%``, ``?``, ``#``, bytes de
    control y cualquier carácter que pudiera cambiar el host o la ruta upstream.
    """
    if len(path) <= _ARTIFACT_PATH_MAX_LENGTH and _ARTIFACT_PATH.fullmatch(path):
        return path
    msg = "invalid artifact path"
    raise ValueError(msg)


def validate_tarball_filename(package: str, filename: str) -> str:
    """Devuelve ``filename`` si es ``<nombre>-<versión>.tgz`` de ``package``.

    Para un paquete con scope, el nombre es la parte tras la barra (``@types/node`` →
    ``node-18.0.0.tgz``). Lanza ``ValueError`` si no pertenece al paquete o no es seguro.
    """
    base = package.rpartition("/")[2]
    pattern = rf"{re.escape(base)}-{_TARBALL_VERSION}\.tgz"
    if base and ".." not in filename and re.fullmatch(pattern, filename):
        return filename
    msg = "invalid tarball filename"
    raise ValueError(msg)
