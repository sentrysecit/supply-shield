"""Descarga en streaming de artefactos upstream con verificación de hash.

El proxy nunca carga un artefacto en memoria: los bytes se reenvían al cliente a
medida que llegan mientras se actualiza un hash en curso. Al cerrarse el stream
upstream, el digest calculado se compara con el esperado y la descarga se aborta si
no coinciden. La allowlist de hosts se aplica antes de emitir cualquier petición.

La descarga se abre en dos pasos: :func:`open_upstream_download` valida el status,
la codificación y el tamaño declarado antes de que el llamador responda nada a su
cliente, y :meth:`UpstreamDownload.iter_verified` reenvía los bytes verificándolos.
Así un 404 o un 503 del upstream se puede convertir en un error HTTP propio en vez
de en un 200 con el cuerpo cortado.
"""

import asyncio
import hashlib
import inspect
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Literal

import httpx
import structlog
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from supply_shield.config import Settings
from supply_shield.metrics import record_upstream_error
from supply_shield.proxy.upstream import (
    UpstreamHostError,
    UpstreamRequestError,
    UpstreamTooLargeError,
    validate_upstream_url,
)

if TYPE_CHECKING:
    from supply_shield.cache.artifacts import ArtifactStore, ArtifactWriter, VerifiedArtifact

__all__ = [
    "DigestAlgorithm",
    "UpstreamDownload",
    "UpstreamIntegrityError",
    "UpstreamTooLargeError",
    "artifact_cache_key",
    "cached_artifact",
    "cached_response",
    "download_writer",
    "open_upstream_download",
    "stream_upstream",
    "verified_response",
]

DigestAlgorithm = Literal["sha512", "sha256", "sha1"]
"""Algoritmos con los que se puede verificar un artefacto.

``sha256`` es el hash de PyPI; ``sha1`` existe solo para versiones antiguas de npm
que no publican un SHA-512 (ver ADR 0014); todo lo demás se verifica con ``sha512``.
"""

_REDIRECT_STATUS_LOWER = 300
_REDIRECT_STATUS_UPPER = 400
_ERROR_STATUS_LOWER = 400
_IDENTITY = "identity"
_CACHEABLE_ALGORITHMS: dict[str, int] = {"sha256": 64, "sha512": 128}
_HEX_DIGITS = frozenset("0123456789abcdef")
_log = structlog.get_logger(__name__)


class UpstreamIntegrityError(httpx.HTTPError):
    """El hash del artefacto descargado no coincidió con el digest esperado."""


def _normalize_expected_digest(expected: str, algorithm: DigestAlgorithm) -> str:
    """Quita un prefijo del algoritmo y pasa a minúsculas el digest hex para comparar."""
    digest = expected.strip()
    for prefix in (f"{algorithm}-", f"{algorithm}:", algorithm):
        if digest.startswith(prefix):
            digest = digest[len(prefix) :]
            break
    return digest.lower()


class UpstreamDownload:
    """Respuesta upstream ya abierta y validada, lista para reenviarse verificada.

    Quien la abre debe consumir :meth:`iter_verified` o llamar a :meth:`aclose`;
    ambos liberan la conexión, y llamarlos más de una vez es inofensivo.
    """

    def __init__(  # noqa: PLR0913 - el escritor de caché acompaña a la descarga que lo verifica
        self,
        response: httpx.Response,
        url: httpx.URL,
        expected_hex: str | None,
        algorithm: DigestAlgorithm,
        settings: Settings,
        *,
        writer: "ArtifactWriter | None" = None,
    ) -> None:
        self._response = response
        self._url = url
        self._expected_hex = expected_hex
        self._algorithm: DigestAlgorithm = algorithm
        self._max_bytes = settings.upstream_max_response_bytes
        self._max_seconds = settings.download_max_seconds
        self._writer = writer
        self._writer_committed = False

    async def iter_verified(
        self,
        *,
        on_verified: Callable[[str], Awaitable[None] | None] | None = None,
    ) -> AsyncIterator[bytes]:
        """Reenvía los bytes tal como llegan y verifica el digest al terminar.

        Los bytes no se decodifican ni se modifican. Si el total pasa el límite de
        tamaño se lanza :class:`UpstreamTooLargeError`, y si el digest no coincide,
        :class:`UpstreamIntegrityError`, para abortar la respuesta en lugar de
        servirla como artefacto válido. La descarga entera no puede durar más de
        ``download_max_seconds``: un upstream que gotea bytes nunca dispara el timeout
        de lectura (por chunk), así que al vencer se lanza :class:`UpstreamRequestError`.
        Cuando el stream termina íntegro, se invoca ``on_verified`` (si se proporcionó)
        con ``"<algoritmo>:<hex>"``.
        """
        hasher = hashlib.new(self._algorithm)
        seen = 0
        deadline = asyncio.get_running_loop().time() + self._max_seconds
        chunks = self._response.aiter_raw()
        try:
            while True:
                try:
                    # El plazo envuelve solo la lectura, nunca un ``yield`` al cliente.
                    async with asyncio.timeout_at(deadline):
                        chunk = await anext(chunks)
                except StopAsyncIteration:
                    break
                except TimeoutError as error:
                    expired = UpstreamRequestError(
                        f"upstream {self._url} exceeded the {self._max_seconds}-second deadline",
                    )
                    record_upstream_error(expired, self._url.host)
                    raise expired from error
                hasher.update(chunk)
                seen += len(chunk)
                if seen > self._max_bytes:
                    failure = UpstreamTooLargeError(
                        f"upstream {self._url} exceeded the {self._max_bytes}-byte limit",
                    )
                    record_upstream_error(failure, self._url.host)
                    raise failure
                if self._writer is not None:
                    await self._copy_to_cache(chunk)
                yield chunk
        finally:
            await self.aclose()
        digest = hasher.hexdigest()
        if self._expected_hex is not None and digest != self._expected_hex:
            mismatch = UpstreamIntegrityError(
                f"{self._algorithm.upper()} of {self._url} did not match the expected digest",
            )
            record_upstream_error(mismatch, self._url.host)
            raise mismatch
        await self._commit_writer()
        if on_verified is not None:
            result = on_verified(f"{self._algorithm}:{digest}")
            if inspect.isawaitable(result):
                await result

    async def abort_writer(self) -> None:
        """Descarta el temporal de la caché porque la descarga no quedó verificada.

        Lo llama la respuesta cuando el cuerpo no llegó completo (hash que no
        coincide, cliente que se fue): sin digest comprobado no se publica nada.
        """
        writer, self._writer = self._writer, None
        if writer is not None:
            await writer.abort()

    async def _copy_to_cache(self, chunk: bytes) -> None:
        """Copia al temporal de la caché el trozo que ya se está reenviando.

        Un fallo de escritura desactiva la caché para esta descarga y se registra:
        el cliente sigue recibiendo los bytes del upstream sin caché.
        """
        writer = self._writer
        if writer is None:
            return
        try:
            await writer.write(chunk)
        except OSError as error:
            self._writer = None
            _log.warning("artifact_cache.tee_failed", reason=type(error).__name__)
            await writer.abort()

    async def _commit_writer(self) -> None:
        """Publica el temporal, solo después de que el digest coincidiera.

        La comparación del digest corre antes que esta llamada, así que un cuerpo
        manipulado nunca queda guardado ni se devuelve como acierto de caché.
        """
        writer = self._writer
        if writer is None:
            return
        try:
            await asyncio.shield(writer.commit())
        except OSError as error:
            _log.warning("artifact_cache.commit_failed", reason=type(error).__name__)
            await writer.abort()
            self._writer = None
            return
        except asyncio.CancelledError:
            raise
        self._writer_committed = True
        self._writer = None

    @property
    def writer_committed(self) -> bool:
        """``True`` si el temporal de esta descarga ya quedó publicado en la caché."""
        return self._writer_committed

    async def aclose(self) -> None:
        """Libera la conexión upstream sin leer el resto del cuerpo.

        También corre cuando el cuerpo se completó, así que nunca comitea ni
        aborta el escritor de la caché: eso solo lo decide el digest.

        Un fallo al cerrar solo se registra: no debe tapar el error de integridad,
        de tamaño o de envío que llevó al cierre, ni saltarse la verificación del hash.
        """
        try:
            await self._response.aclose()
        except Exception as error:  # la limpieza nunca reemplaza al error real
            _log.warning("upstream.close_failed", url=str(self._url), reason=type(error).__name__)


class _VerifiedStreamingResponse(StreamingResponse):
    """Respuesta que libera la conexión upstream aunque el envío se corte a mitad.

    Starlette no cierra el generador si ``send`` falla (cliente que deja de leer,
    plazo vencido): sin este ``finally`` la conexión upstream quedaría abierta.
    """

    def __init__(
        self,
        download: "UpstreamDownload",
        headers: Mapping[str, str] | None,
        on_verified: Callable[[str], Awaitable[None] | None] | None,
    ) -> None:
        super().__init__(
            download.iter_verified(on_verified=on_verified),
            media_type="application/octet-stream",
            headers=headers,
        )
        self._download = download

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._download.aclose()
            if not self._download.writer_committed:
                await self._download.abort_writer()


def verified_response(
    download: "UpstreamDownload",
    headers: Mapping[str, str] | None = None,
    *,
    on_verified: Callable[[str], Awaitable[None] | None] | None = None,
) -> StreamingResponse:
    """Respuesta HTTP que reenvía ``download`` verificado y siempre cierra el upstream.

    Sin ``Content-Length`` a propósito: cortar el stream cuando el hash no coincide
    deja al cliente con un cuerpo incompleto que rechaza.
    """
    return _VerifiedStreamingResponse(download, headers, on_verified)


class _CachedStreamingResponse(StreamingResponse):
    """Respuesta que sirve de la caché un artefacto ya verificado contra su digest.

    Mismas cabeceras que el camino upstream: sin ``Content-Length``, igual que allí,
    y con ``application/octet-stream``, para que un acierto no se distinga de la
    descarga original. El archivo es el mismo handle verificado: los bytes que se
    envían son los que el registry upstream publicó.
    """

    def __init__(
        self,
        artifact: "VerifiedArtifact",
        headers: Mapping[str, str] | None,
        on_verified: Callable[[str], Awaitable[None] | None] | None = None,
    ) -> None:
        super().__init__(
            artifact.iter_chunks(),
            media_type="application/octet-stream",
            headers=headers,
        )
        self._artifact = artifact
        self._on_verified = on_verified

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
            digest = self._artifact.digest
            if self._on_verified is not None and digest is not None:
                result = self._on_verified(digest)
                if inspect.isawaitable(result):
                    await result
        finally:
            await self._artifact.close()


def cached_response(
    artifact: "VerifiedArtifact",
    headers: Mapping[str, str] | None = None,
    *,
    on_verified: Callable[[str], Awaitable[None] | None] | None = None,
) -> StreamingResponse:
    """Respuesta HTTP que sirve un artefacto verificado guardado en la caché."""
    return _CachedStreamingResponse(artifact, headers, on_verified)


async def cached_artifact(
    store: "ArtifactStore | None",
    algorithm: DigestAlgorithm,
    digest: str | None,
    identity: str,
) -> "VerifiedArtifact | None":
    """Artefacto guardado y reverificado para ``identity``, o ``None`` si no está.

    Sin digest conocido (descarga sin verificar), con un algoritmo que no se cachea
    o con la caché desactivada, no hay nada que buscar: la descarga va al upstream.
    """
    key = artifact_cache_key(algorithm, digest)
    if store is None or key is None:
        return None
    return await store.open_verified(key, identity)


async def download_writer(
    store: "ArtifactStore | None",
    algorithm: DigestAlgorithm,
    digest: str | None,
    identity: str,
) -> "ArtifactWriter | None":
    """Escritor para guardar esta descarga, o ``None`` si no se puede cachear.

    El mismo par ``(clave, identidad)`` con el que se busca: la identidad nombra
    el artefacto que la decisión de política acaba de cubrir, así que la entrada
    solo se servirá a una petición con esa misma decisión. La apertura del
    temporal (``mkdir``/``open``) corre fuera del event loop vía
    :func:`asyncio.to_thread`, como el resto de las operaciones de disco.

    Si la caché ya está llena, se omite la escritura en caché y se sigue
    sirviendo el upstream sin caché.
    """
    key = artifact_cache_key(algorithm, digest)
    if store is None or key is None:
        return None
    try:
        if store._occupied() >= store._max_bytes:
            return None
    except OSError as error:
        _log.warning("artifact_cache.occupancy_failed", reason=type(error).__name__)
        return None
    return await asyncio.to_thread(store.open_writer, key, identity)


def artifact_cache_key(algorithm: DigestAlgorithm, digest: str | None) -> str | None:
    """Clave ``<algo>:<hex>`` para cachear un artefacto, o ``None`` si no se cachea.

    Sin digest conocido, con ``sha1`` (el último recurso de npm para versiones
    antiguas, ADR 0014) o con un hex que no cuadra con el algoritmo, el artefacto
    no entra en la caché: se comprueba aquí para no construir nunca una ruta.
    """
    if digest is None or algorithm not in _CACHEABLE_ALGORITHMS:
        return None
    normalized = digest.strip().lower()
    expected = _CACHEABLE_ALGORITHMS[algorithm]
    if len(normalized) != expected or not _HEX_DIGITS.issuperset(normalized):
        return None
    return f"{algorithm}:{normalized}"


async def open_upstream_download(  # noqa: PLR0913 - el escritor acompaña a la descarga que lo verifica
    client: httpx.AsyncClient,
    url: str | httpx.URL,
    expected_digest: str | None,
    settings: Settings,
    algorithm: DigestAlgorithm = "sha512",
    *,
    writer: "ArtifactWriter | None" = None,
) -> UpstreamDownload:
    """Abre la descarga de un artefacto y la valida antes de leer el cuerpo.

    Pide el artefacto sin compresión de transporte (``Accept-Encoding: identity``)
    para que el hash se calcule sobre los mismos bytes que publica el registro.
    Lanza :class:`UpstreamHostError` si la URL o un redirect salen de la allowlist,
    :class:`UpstreamRequestError` ante un error de red, un status de error o una
    codificación inesperada, y :class:`UpstreamTooLargeError` si el tamaño
    declarado ya pasa el límite. Con ``expected_digest`` en ``None`` los bytes se
    reenvían sin verificar (el cliente los comprueba con sus propios hashes).

    Con ``writer``, cada trozo reenviado se copia a la caché; el temporal solo se
    publica cuando el digest calculado coincida con el esperado.
    """
    parsed = validate_upstream_url(url, settings.upstream_hosts)
    expected = (
        _normalize_expected_digest(expected_digest, algorithm)
        if expected_digest is not None
        else None
    )
    max_bytes = settings.upstream_max_response_bytes
    request = client.build_request("GET", parsed, headers={"Accept-Encoding": _IDENTITY})
    try:
        response = await client.send(request, stream=True)
    except httpx.TransportError as error:
        failure = UpstreamRequestError(f"upstream GET {parsed} failed")
        record_upstream_error(failure, parsed.host)
        raise failure from error
    try:
        _check_response(response, parsed, max_bytes)
    except (UpstreamHostError, UpstreamRequestError, UpstreamTooLargeError) as error:
        record_upstream_error(error, parsed.host)
        await response.aclose()
        raise
    except BaseException:
        await response.aclose()
        raise
    return UpstreamDownload(response, parsed, expected, algorithm, settings, writer=writer)


def _check_response(response: httpx.Response, url: httpx.URL, max_bytes: int) -> None:
    """Rechaza redirects, status de error, cuerpos codificados y tamaños excesivos."""
    if _REDIRECT_STATUS_LOWER <= response.status_code < _REDIRECT_STATUS_UPPER:
        raise UpstreamHostError(f"redirect {response.status_code} from {url} is not followed")
    if response.status_code >= _ERROR_STATUS_LOWER:
        raise UpstreamRequestError(f"upstream {url} returned status {response.status_code}")
    encoding = response.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", _IDENTITY):
        raise UpstreamRequestError(f"upstream {url} sent unexpected content-encoding {encoding!r}")
    declared = response.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > max_bytes:
        raise UpstreamTooLargeError(f"upstream {url} exceeded the {max_bytes}-byte limit")


async def stream_upstream(
    client: httpx.AsyncClient,
    url: str | httpx.URL,
    expected_sha512: str,
    settings: Settings,
) -> AsyncIterator[bytes]:
    """Streamea un artefacto upstream, verificando su SHA-512 contra ``expected_sha512``.

    Atajo de :func:`open_upstream_download` + :meth:`UpstreamDownload.iter_verified`
    para quien no necesita validar la respuesta antes de empezar a responder.
    """
    download = await open_upstream_download(client, url, expected_sha512, settings)
    async for chunk in download.iter_verified():
        yield chunk
