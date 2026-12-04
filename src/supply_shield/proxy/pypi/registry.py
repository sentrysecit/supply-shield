"""Cliente del espejo de PyPI: consulta el upstream y arma la respuesta del proxy.

Todo el tráfico sale por el cliente HTTP compartido (D1-1), que aplica la
allowlist de hosts y los reintentos. Desde aquí solo se eligen los endpoints de
PyPI y se delega el parseo a los módulos de índice y metadata.
"""

import httpx

from supply_shield.config import Settings
from supply_shield.core import Ecosystem, UpstreamMetadata
from supply_shield.metrics import record_upstream_error
from supply_shield.proxy.pypi.metadata import parse_pypi_metadata
from supply_shield.proxy.pypi.models import SimpleProject
from supply_shield.proxy.pypi.parse import (
    parse_simple_html,
    parse_simple_json,
    parse_simple_versions,
)
from supply_shield.proxy.upstream import UpstreamRequestError, upstream_get
from supply_shield.proxy.validation import validate_package_name

PYPI_SIMPLE_BASE = "https://pypi.org/simple"
PYPI_JSON_BASE = "https://pypi.org/pypi"

_NOT_FOUND = 404
_ERROR_STATUS_LOWER = 400
_SERVER_ERROR = 500
_SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json, text/html;q=0.1"


class ProjectNotFoundError(LookupError):
    """El registro upstream no conoce el paquete solicitado (404)."""


class InvalidProjectNameError(ValueError):
    """El nombre pedido no es un nombre de proyecto válido según la PEP 503."""


def _normalize(name: str) -> str:
    """Normaliza ``name`` (PEP 503) o lanza :class:`InvalidProjectNameError`."""
    try:
        return validate_package_name(Ecosystem.PYPI, name)
    except ValueError as error:
        raise InvalidProjectNameError(name) from error


def _json_object(response: httpx.Response, url: str) -> dict[str, object]:
    """Cuerpo JSON del upstream como objeto, o :class:`UpstreamRequestError` (502).

    Un JSON inválido, que no es un objeto o anidado sin fin (``RecursionError``) no
    debe convertirse en un 500.
    """
    try:
        payload: object = response.json()
    except (ValueError, RecursionError) as error:
        raise UpstreamRequestError(f"upstream {url} sent invalid JSON") from error
    if not isinstance(payload, dict):
        raise UpstreamRequestError(f"upstream {url} did not send a JSON object")
    return payload


class PyPIRegistry:
    """Acceso de solo lectura al índice simple y a la JSON API de PyPI."""

    def __init__(self, client: httpx.AsyncClient, settings: Settings) -> None:
        self._client = client
        self._settings = settings
        # Los artefactos usan su propio límite de tamaño (las wheels de torch o CUDA
        # pasan de los 512 MiB del límite general); el resto de ajustes es el mismo.
        self._artifact_settings = settings.model_copy(
            update={"upstream_max_response_bytes": settings.pypi_max_artifact_bytes}
        )

    @property
    def client(self) -> httpx.AsyncClient:
        """Cliente HTTP compartido, para que el router streamee archivos con él."""
        return self._client

    @property
    def settings(self) -> Settings:
        """Ajustes de ejecución, incluidos timeouts y límite de tamaño."""
        return self._settings

    @property
    def artifact_settings(self) -> Settings:
        """Ajustes para descargar wheels y sdists: los mismos, con el límite de PyPI.

        ``upstream_max_response_bytes`` vale aquí ``pypi_max_artifact_bytes``.
        """
        return self._artifact_settings

    async def fetch_index(self, name: str) -> SimpleProject:
        """Descarga y parsea el índice simple de ``name`` desde el upstream.

        Lanza :class:`InvalidProjectNameError` sin consultar el upstream si el nombre
        no es válido, y :class:`ProjectNotFoundError` si el upstream no lo conoce.
        """
        normalized = _normalize(name)
        url = f"{self._settings.pypi_registry_url}/simple/{normalized}/"
        response = await upstream_get(
            self._client, url, self._settings, headers={"Accept": _SIMPLE_ACCEPT}
        )
        self._raise_for_status(response, url)
        return self._parse_index(normalized, response, base_url=url)

    async def fetch_metadata(self, name: str) -> UpstreamMetadata:
        """Descarga la JSON API de PyPI y la convierte en ``UpstreamMetadata``.

        Lanza :class:`InvalidProjectNameError` sin consultar el upstream si el nombre
        no es válido.
        """
        normalized = _normalize(name)
        url = f"{self._settings.pypi_registry_url}/pypi/{normalized}/json"
        response = await upstream_get(self._client, url, self._settings)
        self._raise_for_status(response, url)
        return parse_pypi_metadata(normalized, _json_object(response, url))

    @staticmethod
    def _parse_index(name: str, response: httpx.Response, *, base_url: str) -> SimpleProject:
        content_type = response.headers.get("content-type", "")
        if "json" in content_type.lower():
            payload = _json_object(response, str(response.url))
            return SimpleProject(
                name=name,
                files=parse_simple_json(payload, base_url=base_url),
                versions=parse_simple_versions(payload),
            )
        return SimpleProject(name=name, files=parse_simple_html(response.text, base_url=base_url))

    @staticmethod
    def _raise_for_status(response: httpx.Response, url: str) -> None:
        if response.status_code == _NOT_FOUND:
            raise ProjectNotFoundError(url)
        if response.status_code >= _ERROR_STATUS_LOWER:
            failure = UpstreamRequestError(f"upstream {url} returned status {response.status_code}")
            # Un 5xx ya se contó en upstream_get; aquí quedan los 4xx que no son 404.
            if response.status_code < _SERVER_ERROR:
                record_upstream_error(failure, httpx.URL(url).host)
            raise failure
