"""Almacén de artefactos en disco, direccionado por contenido y verificado.

Cada artefacto se guarda en ``<root>/<algo>/<dos hex>/<hex>``: el nombre del
archivo es su digest, así que el mismo contenido ocupa un solo archivo. Un
artefacto solo se sirve después de recalcular ese digest sobre el mismo archivo
abierto, en trozos de :data:`CHUNK_BYTES`, de extremo a extremo: un archivo
corrupto o manipulado en disco nunca llega al cliente. La caché nunca reemplaza
a la decisión de política, así que cada entrada guarda en un sidecar ``.ids``
las identidades que una decisión cubrió y solo se sirve a una petición que traiga
una de ellas. Ninguna escritura carga el artefacto en memoria: los trozos se
pasan al disco a medida que llegan.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import secrets
import shutil
import threading
from collections.abc import AsyncIterator
from pathlib import Path
from typing import BinaryIO, NamedTuple
from urllib.parse import quote, unquote

import structlog

from supply_shield.config import Settings

__all__ = [
    "CHUNK_BYTES",
    "ArtifactStore",
    "ArtifactWriter",
    "VerifiedArtifact",
]

_log = structlog.get_logger(__name__)

CHUNK_BYTES = 64 * 1024

_DIGEST_HEX_CHARS = {"sha256": 64, "sha512": 128}
_HEX_DIGITS = frozenset("0123456789abcdef")
_TMP_DIRNAME = ".tmp"
_SIDECAR_SUFFIX = ".ids"
_MAX_IDENTITY_CHARS = 1024


class _Key(NamedTuple):
    """Clave ya validada: algoritmo y digest hexadecimal en minúsculas."""

    algorithm: str
    digest: str


def _parse_key(key: str) -> _Key:
    """Valida ``<algo>:<hex en minúsculas>`` antes de construir ninguna ruta.

    La ruta en disco se deriva de esta clave, así que cualquier otra forma
    (sin algoritmo, con mayúsculas, con la longitud de otro algoritmo o con
    un algoritmo que no se cachea) es un error del llamador.
    """
    algorithm, separator, digest = key.partition(":")
    if not separator:
        msg = "artifact key must be '<algorithm>:<hex digest>'"
        raise ValueError(msg)
    expected = _DIGEST_HEX_CHARS.get(algorithm)
    if expected is None:
        allowed = ", ".join(sorted(_DIGEST_HEX_CHARS))
        msg = f"artifact algorithm must be one of {allowed}, got {algorithm!r}"
        raise ValueError(msg)
    if len(digest) != expected or not _HEX_DIGITS.issuperset(digest):
        msg = f"artifact {algorithm} digest must be {expected} lowercase hex characters"
        raise ValueError(msg)
    return _Key(algorithm, digest)


def _checked_identity(identity: str) -> str:
    """Rechaza una identidad vacía o demasiado larga para registrarse."""
    if not identity:
        msg = "artifact identity must not be empty"
        raise ValueError(msg)
    if len(identity) > _MAX_IDENTITY_CHARS:
        msg = f"artifact identity must be at most {_MAX_IDENTITY_CHARS} characters"
        raise ValueError(msg)
    return identity


def _encode_identity(identity: str) -> str:
    """Deja la identidad como una línea del sidecar, sea cual sea su contenido.

    Se escapa todo lo que no sea alfanumérico, así que un salto de línea o un
    NUL en el nombre de un archivo no puede inventarse otra identidad ni romper
    el formato de una identidad por línea.
    """
    return quote(identity, safe="")


def _decode_identity(line: str) -> str:
    """Invierte :func:`_encode_identity`."""
    return unquote(line)


class VerifiedArtifact:
    """Artefacto ya verificado contra su digest, abierto y listo para servirse."""

    def __init__(self, handle: BinaryIO, size: int, digest: str | None = None) -> None:
        self._handle = handle
        self._size = size
        self._digest = digest

    @property
    def size(self) -> int:
        """Bytes del artefacto, contados durante la verificación."""
        return self._size

    @property
    def digest(self) -> str | None:
        """Digest verificado ``<algoritmo>:<hex>`` del artefacto."""
        return self._digest

    async def iter_chunks(self) -> AsyncIterator[bytes]:
        """Lee el artefacto en trozos de :data:`CHUNK_BYTES` desde el handle abierto.

        Es el mismo handle que se verificó: la ruta no se vuelve a abrir, así que
        no hay ventana entre comprobar el digest y servir los bytes.
        """
        while chunk := await asyncio.to_thread(self._handle.read, CHUNK_BYTES):
            yield chunk

    async def close(self) -> None:
        """Cierra el handle; llamarla más de una vez es inofensivo."""
        with contextlib.suppress(OSError):
            await asyncio.to_thread(self._handle.close)


class ArtifactWriter:
    """Escritor de un artefacto: escribe a un temporal y solo ``commit`` lo publica.

    Ningún fallo de disco sale de aquí. Si escribir, confirmar o abortar falla,
    la caché se desactiva para esa descarga y el fallo queda registrado, para
    que el cliente siga recibiendo los bytes del upstream sin caché.
    """

    def __init__(self, store: ArtifactStore, key: _Key, identity: str) -> None:
        self._store = store
        self._key = key
        self._identity = identity
        self._encoded_identity = _encode_identity(identity)
        self._tmp_path: Path | None = None
        self._handle: BinaryIO | None = None
        self._size = 0
        self._reserved = 0
        self._released = False
        self._failed = False
        self._published = False
        self._tmp_path = store._new_temporary(key)
        try:
            store._tmp_dir().mkdir(parents=True, exist_ok=True)
            self._handle = self._tmp_path.open("wb")
        except OSError as error:
            store._report("open", error)
            self._failed = True

    async def __aenter__(self) -> ArtifactWriter:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: object | None,
    ) -> None:
        if not self._published:
            await self.abort()

    async def write(self, chunk: bytes) -> None:
        """Añade un trozo al temporal; tras un fallo, el resto se descarta.

        El tope de bytes se respeta ya al escribir: si este trozo no cabe en el
        presupuesto que queda (lo guardado más lo que otros escritores reservan),
        la descarga deja de cachearse y el cliente sigue recibiendo el upstream.
        """
        handle = self._handle
        if handle is None or self._failed:
            return
        try:
            reserved = await asyncio.to_thread(self._store._try_reserve, len(chunk))
        except OSError as error:
            await self._fail("reserve", error)
            return
        if not reserved:
            await self._skip_cache()
            return
        try:
            await asyncio.to_thread(handle.write, chunk)
        except OSError as error:
            self._store._release_inflight(len(chunk))
            await self._fail("write", error)
            return
        self._size += len(chunk)
        self._reserved += len(chunk)

    async def commit(self) -> None:
        """Publica el temporal si cabe en el tope y registra la identidad cubierta."""
        if self._failed:
            self._release_reservation()
            return
        handle, self._handle = self._handle, None
        if handle is not None:
            try:
                try:
                    await asyncio.to_thread(handle.close)
                except OSError as error:
                    await self._fail("commit", error)
                    return
                await self._publish()
            finally:
                self._release_reservation()
        else:
            self._release_reservation()

    async def abort(self) -> None:
        """Descarta el temporal; nunca lanza, aunque el disco falle."""
        handle, self._handle = self._handle, None
        if handle is not None:
            try:
                await asyncio.to_thread(handle.close)
            except OSError as error:
                await self._fail("abort", error)
                return
        try:
            await self._discard_temporary()
        except OSError as error:
            await self._fail("abort", error)
        self._release_reservation()

    async def _publish(self) -> bool:
        """Coloca el temporal en su sitio; ``False`` si no se guardó nada."""
        try:
            blocked_by_cap = await asyncio.to_thread(self._place)
        except OSError as error:
            await self._fail("commit", error)
            return False
        self._published = True
        if blocked_by_cap:
            return False
        await self._register()
        return True

    def _place(self) -> bool:
        """Mueve el temporal a su ruta final y dice si el tope de bytes lo impidió.

        Todo el tramo (tamaño de la entrada, comprobación del tope, publicación
        y cargo) corre bajo el candado del almacén: dos publicaciones simultáneas
        no pueden pasar las dos contra un saldo obsoleto.
        """
        tmp = self._tmp_path
        if tmp is None:
            return True
        entry = self._store._entry_path(self._key)
        with self._store._lock:
            stored = self._store._entry_size(entry)
            if stored:
                self._discard_temporary_sync()
                return False
            charge = self._size
            if charge > 0 and self._store._occupied() + charge > self._store._max_bytes:
                self._store._report_full(self._key)
                self._discard_temporary_sync()
                return True
            entry.parent.mkdir(parents=True, exist_ok=True)
            tmp.replace(entry)
            self._store._charge(charge)
            return False

    async def _register(self) -> None:
        """Añade esta identidad al sidecar de la entrada, reescribéndolo atómico."""
        if self._failed:
            return
        identities = await asyncio.to_thread(self._store._read_identities, self._key)
        if self._identity in identities:
            return
        encoded = frozenset(_encode_identity(line) for line in identities)
        try:
            await asyncio.to_thread(self._write_sidecar, encoded | {self._encoded_identity})
        except OSError as error:
            await self._fail("commit", error)

    def _write_sidecar(self, identities: frozenset[str]) -> None:
        """Reescribe el sidecar entero vía un temporal: nunca queda a medias."""
        target = self._store._identities_path(self._key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._store._new_temporary(self._key)
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text("".join(f"{line}\n" for line in sorted(identities)))
        tmp.replace(target)

    async def _discard_temporary(self) -> None:
        """Borra el temporal y quita ``.tmp`` cuando ya no queda nadie escribiendo."""
        await asyncio.to_thread(self._discard_temporary_sync)

    def _discard_temporary_sync(self) -> None:
        tmp = self._tmp_path
        if tmp is None:
            return
        tmp_dir = self._store._tmp_dir()
        tmp.unlink(missing_ok=True)
        try:
            leftovers = list(tmp_dir.iterdir())
        except FileNotFoundError:
            return
        if not leftovers:
            with contextlib.suppress(OSError):
                tmp_dir.rmdir()

    async def _fail(self, operation: str, error: BaseException) -> None:
        """Desactiva la caché para esta descarga y deja rastro del fallo."""
        if self._failed:
            return
        self._failed = True
        self._store._report(operation, error)
        handle, self._handle = self._handle, None
        if handle is not None:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(handle.close)
        with contextlib.suppress(OSError):
            await self._discard_temporary()
        self._release_reservation()

    async def _skip_cache(self) -> None:
        """El tope de bytes no tiene sitio: esta descarga deja de cachearse.

        No es un fallo de disco. Se avisa una sola vez por almacén, se descarta
        el temporal y se libera lo reservado; el cliente sigue recibiendo
        íntegros los bytes del upstream.
        """
        if self._failed:
            return
        self._failed = True
        self._store._report_full(self._key)
        handle, self._handle = self._handle, None
        if handle is not None:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(handle.close)
        with contextlib.suppress(OSError):
            await self._discard_temporary()
        self._release_reservation()

    def _release_reservation(self) -> None:
        """Devuelve al almacén los bytes que este escritor tenía reservados."""
        if self._released:
            return
        self._released = True
        reserved, self._reserved = self._reserved, 0
        if reserved:
            self._store._release_inflight(reserved)


class ArtifactStore:
    """Almacén de artefactos en disco direccionado por contenido.

    Un único almacén por raíz. Los bytes ocupados se cuentan con un solo
    recorrido del árbol en el primer uso y luego se mantienen al día: el tope
    ``artifacts_max_bytes`` no desaloja nada, al llegar los artefactos nuevos
    simplemente no se cachean. Las lecturas nunca crean directorios; solo
    escribir los crea. Al construir se borran los temporales de una ejecución
    anterior, porque nadie los va a completar. Un candado protege la cuenta de
    bytes y lo que los escritores reservan en sus temporales, para que el tope
    se respete también entre descargas concurrentes.
    """

    def __init__(self, settings: Settings) -> None:
        self._root = Path(settings.artifacts_dir)
        self._max_bytes = settings.artifacts_max_bytes
        self._lock = threading.RLock()
        self._stored_bytes: int | None = None
        self._inflight_bytes = 0
        self._logged_full = False
        self._drop_stale_temporaries()

    async def open_verified(self, key: str, identity: str) -> VerifiedArtifact | None:
        """Devuelve el artefacto ``key`` solo si su digest coincide y ``identity`` lo cubre.

        Sin esa identidad registrada la entrada es un fallo: nadie autorizó
        servirla a esta petición. El archivo se abre una sola vez y se recalcula
        su digest sobre ese mismo handle; solo al coincidir se rebobina para
        servirlo, y si no coincide se borra y se devuelve ``None``.
        """
        parsed = _parse_key(key)
        identity = _checked_identity(identity)
        if identity not in await asyncio.to_thread(self._read_identities, parsed):
            return None
        entry = self._contained(self._entry_path(parsed))
        if entry is None:
            return None
        handle = await self._open(entry)
        if handle is None:
            return None
        hasher = hashlib.new(parsed.algorithm)
        seen = 0
        try:
            while chunk := await asyncio.to_thread(handle.read, CHUNK_BYTES):
                hasher.update(chunk)
                seen += len(chunk)
        except OSError as error:
            await self._close(handle)
            self._report("verify", error)
            return None
        if hasher.hexdigest() == parsed.digest:
            await asyncio.to_thread(handle.seek, 0)
            return VerifiedArtifact(handle, seen, digest=f"{parsed.algorithm}:{parsed.digest}")
        _log.warning(
            "artifact_cache.integrity_mismatch",
            operation="verify",
            algorithm=parsed.algorithm,
        )
        await self._discard_entry(entry, parsed, handle)
        return None

    def open_writer(self, key: str, identity: str) -> ArtifactWriter:
        """Abre un escritor para ``key`` escribiendo a un temporal de ``.tmp``.

        La clave y la identidad se validan aquí, antes de tocar el disco: una
        clave inválida es un error del llamador y lanza ``ValueError``.
        """
        parsed = _parse_key(key)
        identity = _checked_identity(identity)
        return ArtifactWriter(self, parsed, identity)

    def _tmp_dir(self) -> Path:
        return self._root / _TMP_DIRNAME

    def _entry_dir(self, key: _Key) -> Path:
        return self._root / key.algorithm / key.digest[:2]

    def _entry_path(self, key: _Key) -> Path:
        return self._entry_dir(key) / key.digest

    def _identities_path(self, key: _Key) -> Path:
        return self._entry_dir(key) / f"{key.digest}{_SIDECAR_SUFFIX}"

    def _contained(self, path: Path) -> Path | None:
        """Ruta real de ``path``, o ``None`` si un enlace la saca de la raíz.

        Un enlace plantado dentro del almacén que apunte fuera no se sigue
        nunca: la ruta final resuelta tiene que caer dentro de la raíz.
        """
        try:
            resolved = path.resolve()
            root = self._root.resolve()
        except OSError:
            return None
        return resolved if resolved.is_relative_to(root) else None

    def _entry_size(self, path: Path) -> int:
        """Bytes que ocupa ya una entrada real dentro de la raíz, o 0 si no está."""
        if self._contained(path) is None:
            return 0
        try:
            return path.stat().st_size
        except FileNotFoundError:
            return 0

    def _read_identities(self, key: _Key) -> frozenset[str]:
        """Identidades registradas para ``key``; vacío si no hay sidecar legible."""
        path = self._contained(self._identities_path(key))
        if path is None:
            return frozenset()
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return frozenset()
        except OSError as error:
            self._report("read_identities", error)
            return frozenset()
        return frozenset(_decode_identity(line) for line in raw.splitlines() if line)

    def _occupied(self) -> int:
        """Bytes ya ocupados: un solo recorrido en el primer uso, luego incrementales."""
        with self._lock:
            if self._stored_bytes is None:
                self._stored_bytes = self._scan()
            return self._stored_bytes

    def _scan(self) -> int:
        """Suma los artefactos guardados, sin seguir enlaces ni contar temporales."""
        total = 0
        for path in self._root.rglob("*"):
            if path.is_dir() or path.is_symlink():
                continue
            relative = path.relative_to(self._root)
            if _TMP_DIRNAME in relative.parts or path.name.endswith(_SIDECAR_SUFFIX):
                continue
            total += path.stat().st_size
        return total

    def _charge(self, delta: int) -> None:
        """Ajusta la cuenta incremental; si aún no se calculó, el recorrido la dará."""
        with self._lock:
            if self._stored_bytes is not None:
                self._stored_bytes += delta

    def _try_reserve(self, delta: int) -> bool:
        """Reserva ``delta`` bytes para un temporal si caben en el tope compartido.

        Reservar bajo el candado es lo que mantiene el tope entre escritores
        concurrentes del mismo almacén: el siguiente escritor ya ve esta reserva.
        """
        with self._lock:
            if self._stored_bytes is None:
                self._stored_bytes = self._scan()
            if delta > self._max_bytes - self._stored_bytes - self._inflight_bytes:
                return False
            self._inflight_bytes += delta
            return True

    def _release_inflight(self, delta: int) -> None:
        """Devuelve bytes reservados de un temporal que ya no se publicará."""
        with self._lock:
            if delta:
                self._inflight_bytes = max(0, self._inflight_bytes - delta)

    def _invalidate_occupancy(self) -> None:
        """Fuerza recalcular los bytes ocupados desde el disco en la próxima lectura.

        Se usa tras descartar una entrada: lo que hay en disco es la verdad, no
        una cuenta incremental que pudo quedar pasada o negativa. Nunca resta un
        tamaño a ciegas, así que el contador no baja de lo real ni se vuelve
        negativo aunque el archivo haya crecido o el ``unlink`` haya fallado.
        """
        with self._lock:
            self._stored_bytes = None

    def _new_temporary(self, key: _Key) -> Path:
        """Nombre único en ``.tmp``: dos escritores de la misma clave no se pisan."""
        unique = secrets.token_hex(8)
        return self._tmp_dir() / f"{key.algorithm}-{key.digest[:16]}-{unique}.tmp"

    def _drop_stale_temporaries(self) -> None:
        """Borra los temporales de una ejecución anterior: nadie los completará.

        Si ``.tmp`` no se puede enumerar (p. ej. por permisos), se registra y se
        sigue: la caché es opcional y un directorio ilegible no puede abortar el
        arranque de la aplicación.
        """
        tmp_dir = self._tmp_dir()
        if tmp_dir.is_symlink() or not tmp_dir.is_dir():
            return
        try:
            for entry in tmp_dir.iterdir():
                try:
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink()
                except OSError as error:
                    self._report("cleanup", error)
            if not list(tmp_dir.iterdir()):
                with contextlib.suppress(OSError):
                    tmp_dir.rmdir()
        except OSError as error:
            self._report("cleanup", error)

    async def _open(self, path: Path) -> BinaryIO | None:
        """Abre ``path`` para leer; ``None`` si no está o el disco falla."""
        try:
            return await asyncio.to_thread(path.open, "rb")
        except FileNotFoundError:
            return None
        except OSError as error:
            self._report("open", error)
            return None

    async def _close(self, handle: BinaryIO) -> None:
        with contextlib.suppress(OSError):
            await asyncio.to_thread(handle.close)

    async def _discard_entry(self, entry: Path, key: _Key, handle: BinaryIO) -> None:
        """Borra una entrada cuyo digest no coincide: no se vuelve a servir.

        Tras el intento de borrado se recalcula la cuenta desde el disco en vez
        de restar un tamaño: así el contador refleja lo que hay de verdad aunque
        el archivo haya crecido en disco o el ``unlink`` haya fallado, y nunca
        queda negativo ni por debajo de lo real.
        """
        await self._close(handle)
        sidecar = self._contained(self._identities_path(key))
        try:
            await asyncio.to_thread(entry.unlink, True)
            if sidecar is not None:
                await asyncio.to_thread(sidecar.unlink, True)
        except OSError as error:
            self._report("discard", error)
        self._invalidate_occupancy()

    def _report(self, operation: str, error: BaseException) -> None:
        """Registra un fallo de disco: la caché se desactiva para esa descarga."""
        _log.warning(
            "artifact_cache.write_failed",
            operation=operation,
            reason=type(error).__name__,
        )

    def _report_full(self, key: _Key) -> None:
        """Avisa una sola vez por almacén de que el tope de bytes está lleno."""
        if self._logged_full:
            return
        self._logged_full = True
        _log.info(
            "artifact_cache.full",
            algorithm=key.algorithm,
            digest=key.digest,
            max_bytes=self._max_bytes,
        )
