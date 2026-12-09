"""Pruebas de endurecimiento de ArtifactStore (cache/artifacts.py).

Cubren lo que un atacante o un disco roto le pueden hacer al almacén:
identidades y claves mal formadas, enlaces plantados dentro de la raíz, fallos
de disco en escribir, confirmar y abortar, escrituras concurrentes de la misma
clave y el límite de memoria de un artefacto grande.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import structlog
from structlog.testing import LogCapture
from structlog.typing import EventDict

from supply_shield.cache import artifacts as artifacts_module
from supply_shield.cache.artifacts import CHUNK_BYTES, ArtifactStore, ArtifactWriter
from supply_shield.config import Settings
from supply_shield.proxy.download import UpstreamDownload

_IDENTITY = "npm:@scope/pkg/-/pkg-1.0.0.tgz"
_OTHER_IDENTITY = "npm:@scope/other/-/other-2.0.0.tgz"
_PREFIX_BYTES = 1024


@pytest.fixture
def store(tmp_path: Path) -> ArtifactStore:
    """Almacén sobre un directorio que todavía no existe."""
    return ArtifactStore(Settings(_env_file=None, artifacts_dir=str(tmp_path / "artifacts")))


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch) -> list[EventDict]:
    """Eventos de log del almacén, capturados sin depender del pipeline global."""
    capture = LogCapture()
    monkeypatch.setattr(artifacts_module, "_log", structlog.wrap_logger(None, processors=[capture]))
    return capture.entries


def sha256_key(data: bytes) -> str:
    """Clave ``sha256:<hex>`` de ``data``."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def entry_path(root: Path, key: str) -> Path:
    """Ruta esperada de la entrada dentro de la raíz del almacén."""
    _, _, digest = key.partition(":")
    return root / "sha256" / digest[:2] / digest


async def commit(store: ArtifactStore, key: str, identity: str, data: bytes) -> None:
    """Pasa ``data`` por un escritor y lo publica."""
    async with store.open_writer(key, identity) as writer:
        for start in range(0, len(data), _PREFIX_BYTES):
            await writer.write(data[start : start + _PREFIX_BYTES])
        await writer.commit()


async def read_verified(store: ArtifactStore, key: str, identity: str) -> bytes | None:
    """Contenido del artefacto verificado, o ``None`` si es un fallo."""
    artifact = await store.open_verified(key, identity)
    if artifact is None:
        return None
    try:
        return b"".join([chunk async for chunk in artifact.iter_chunks()])
    finally:
        await artifact.close()


@pytest.mark.parametrize(
    "identity",
    [
        "npm:pkg/-/file name with spaces.tgz",
        "npm:pkg/-/new\nline.tgz",
        "npm:pkg/-/nul\x00byte.tgz",
        "npm:pkg/-/../traversal.tgz",
        "pypi:project/-/100%-encoded.tgz",
        "x" * 1024,
    ],
)
async def test_odd_identities_round_trip_through_the_sidecar(
    store: ArtifactStore, identity: str
) -> None:
    """Una identidad con cualquier contenido se registra y se recupera igual."""
    data = b"odd identity artifact"
    key = sha256_key(data)

    await commit(store, key, identity, data)

    assert await read_verified(store, key, identity) == data


@pytest.mark.parametrize(
    ("identity", "reason"),
    [("", r"must not be empty"), ("x" * 1025, r"at most 1024 characters")],
)
async def test_unregistrable_identity_is_rejected(
    store: ArtifactStore, identity: str, reason: str
) -> None:
    """Una identidad vacía o demasiado larga no se puede vincular a una entrada."""
    with pytest.raises(ValueError, match=reason):
        store.open_writer(sha256_key(b"data"), identity)


async def test_percent_in_an_identity_survives_a_second_writer(store: ArtifactStore) -> None:
    """Un ``%`` literal en una identidad no se reinterpreta al reescribir el sidecar."""
    first = "npm:pkg/-/a%41b.tgz"
    second = "npm:pkg/-/c%42d.tgz"
    data = b"percent identities"
    key = sha256_key(data)
    await commit(store, key, first, data)
    await commit(store, key, second, data)

    assert await read_verified(store, key, first) == data
    assert await read_verified(store, key, second) == data


async def test_identity_of_another_download_is_a_miss_even_with_the_same_key(
    store: ArtifactStore,
) -> None:
    """El digest público de un artefacto no sirve para pedirlo con otra identidad."""
    data = b"cross identity"
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)

    assert await store.open_verified(key, _OTHER_IDENTITY) is None


async def test_symlinked_entry_is_never_followed(store: ArtifactStore, tmp_path: Path) -> None:
    """Un enlace plantado en la ruta de la entrada no se sigue fuera de la raíz."""
    root = tmp_path / "artifacts"
    data = b"inside the store"
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)
    entry = entry_path(root, key)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"bytes that live outside the store")
    entry.unlink()
    entry.symlink_to(outside)

    assert await store.open_verified(key, _IDENTITY) is None
    assert outside.read_bytes() == b"bytes that live outside the store"


async def test_symlinked_sidecar_is_never_followed(store: ArtifactStore, tmp_path: Path) -> None:
    """Un sidecar enlazado fuera de la raíz no se lee: la entrada queda sin identidades."""
    root = tmp_path / "artifacts"
    data = b"sidecar binding"
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)
    sidecar = entry_path(root, key).with_name(f"{key.partition(':')[2]}.ids")
    outside = tmp_path / "outside.ids"
    outside.write_text("npm:pkg/-/other.tgz\n")
    sidecar.unlink()
    sidecar.symlink_to(outside)

    assert await store.open_verified(key, _IDENTITY) is None
    assert await read_verified(store, key, _IDENTITY) is None


async def test_symlinked_tmp_dir_is_not_cleaned_or_followed(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """``.tmp`` como enlace a otro sitio no se recorre ni se borra su contenido."""
    root = tmp_path / "artifacts"
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    victim = outside / "keep.me"
    victim.write_bytes(b"not ours")
    (root).mkdir(parents=True)
    (root / ".tmp").symlink_to(outside, target_is_directory=True)

    assert await store.open_verified(sha256_key(b"anything"), _IDENTITY) is None
    assert victim.exists()


class _BrokenHandle:
    """Handle que falla al escribir, para inyectar un error de disco."""

    def write(self, chunk: bytes) -> int:
        raise OSError("no space left on device")

    def close(self) -> None:
        return None


async def test_write_error_disables_caching_for_that_download_only(
    store: ArtifactStore, logs: list[EventDict]
) -> None:
    """Un fallo al escribir no lanza, no deja nada y no inutiliza el almacén."""
    data = b"write failure"
    key = sha256_key(data)
    writer = store.open_writer(key, _IDENTITY)
    handle = writer._handle
    assert handle is not None
    handle.close()
    writer._handle = _BrokenHandle()  # type: ignore[assignment]

    await writer.write(data)
    await writer.commit()
    await writer.abort()

    assert await store.open_verified(key, _IDENTITY) is None
    failed = [event for event in logs if event["event"] == "artifact_cache.write_failed"]
    assert any(event.get("operation") == "write" for event in failed)

    repaired = b"written after the failure"
    await commit(store, sha256_key(repaired), _IDENTITY, repaired)
    assert await read_verified(store, sha256_key(repaired), _IDENTITY) == repaired


async def test_commit_error_is_swallowed_and_logged(
    store: ArtifactStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    logs: list[EventDict],
) -> None:
    """Un fallo al mover el temporal no llega al cliente y queda registrado."""
    data = b"commit failure"
    key = sha256_key(data)

    def explode(self: Path, target: Path) -> Path:
        raise OSError("read-only file system")

    monkeypatch.setattr(Path, "replace", explode)
    await commit(store, key, _IDENTITY, data)

    assert await store.open_verified(key, _IDENTITY) is None
    assert not entry_path(tmp_path / "artifacts", key).exists()
    assert any(
        event["event"] == "artifact_cache.write_failed" and event.get("operation") == "commit"
        for event in logs
    )


async def test_abort_error_is_swallowed_and_logged(
    store: ArtifactStore, monkeypatch: pytest.MonkeyPatch, logs: list[EventDict]
) -> None:
    """Un fallo al borrar el temporal tampoco lanza ni deja la entrada publicada."""
    data = b"abort failure"
    key = sha256_key(data)

    def explode(self: Path, missing_ok: bool = False) -> None:
        raise OSError("permission denied")

    monkeypatch.setattr(Path, "unlink", explode)
    async with store.open_writer(key, _IDENTITY) as writer:
        await writer.write(data)

    assert await store.open_verified(key, _IDENTITY) is None
    assert any(
        event["event"] == "artifact_cache.write_failed" and event.get("operation") == "abort"
        for event in logs
    )


async def test_full_cap_is_logged_once_per_store(tmp_path: Path, logs: list[EventDict]) -> None:
    """Al llenarse el tope, el aviso sale una sola vez aunque se rechacen varios."""
    settings = Settings(
        _env_file=None, artifacts_dir=str(tmp_path / "artifacts"), artifacts_max_bytes=256
    )
    store = ArtifactStore(settings)
    stored = b"a" * 200
    blocked_one = b"b" * 300
    blocked_two = b"c" * 300

    await commit(store, sha256_key(stored), _IDENTITY, stored)
    await commit(store, sha256_key(blocked_one), _OTHER_IDENTITY, blocked_one)
    await commit(store, sha256_key(blocked_two), _IDENTITY, blocked_two)

    full_events = [event for event in logs if event["event"] == "artifact_cache.full"]
    assert len(full_events) == 1
    assert await read_verified(store, sha256_key(stored), _IDENTITY) == stored
    assert await store.open_verified(sha256_key(blocked_one), _OTHER_IDENTITY) is None


async def test_concurrent_writers_and_reader_of_one_key(store: ArtifactStore) -> None:
    """Dos descargas simultáneas de la misma clave dejan un archivo legible."""
    data = b"c" * 9000
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)

    async def download(identity: str) -> None:
        async with store.open_writer(key, identity) as writer:
            for start in range(0, len(data), 3000):
                await writer.write(data[start : start + 3000])
            await writer.commit()

    during, first, second = await asyncio.gather(
        read_verified(store, key, _IDENTITY),
        download(_IDENTITY),
        download(_OTHER_IDENTITY),
    )

    assert during == data
    assert first is None
    assert second is None
    assert await read_verified(store, key, _IDENTITY) == data
    assert await read_verified(store, key, _OTHER_IDENTITY) == data


async def test_large_artifact_is_hashed_and_served_in_fixed_chunks(store: ArtifactStore) -> None:
    """Un artefacto de 64 MiB se verifica y se sirve en trozos de 64 KiB.

    El test escribe y lee un trozo cada vez: si el almacén cargara el artefacto
    entero en memoria, el tamaño de cada trozo leído no sería el fijo.
    """
    chunk = bytes(range(256)) * 256
    repeats = 64 * 1024 * 1024 // CHUNK_BYTES
    assert CHUNK_BYTES == 64 * 1024
    assert len(chunk) == CHUNK_BYTES
    hasher = hashlib.sha256()
    for _ in range(repeats):
        hasher.update(chunk)
    key = f"sha256:{hasher.hexdigest()}"
    identity = _IDENTITY

    async with store.open_writer(key, identity) as writer:
        for _ in range(repeats):
            await writer.write(chunk)
        await writer.commit()

    artifact = await store.open_verified(key, identity)
    assert artifact is not None
    assert artifact.size == repeats * CHUNK_BYTES
    served = 0
    async for piece in artifact.iter_chunks():
        assert len(piece) == CHUNK_BYTES
        served += 1
    assert served == repeats
    await artifact.close()


async def test_an_oversized_artifact_is_never_staged_into_the_cache(tmp_path: Path) -> None:
    """Un artefacto que no cabe en el tope no llega a ocupar el temporal."""
    root = tmp_path / "artifacts"
    settings = Settings(_env_file=None, artifacts_dir=str(root), artifacts_max_bytes=10)
    store = ArtifactStore(settings)
    data = b"x" * 200
    key = sha256_key(data)

    async with store.open_writer(key, _IDENTITY) as writer:
        await writer.write(data)
        assert writer._size <= settings.artifacts_max_bytes

    assert await store.open_verified(key, _IDENTITY) is None
    assert not entry_path(root, key).exists()
    assert store._inflight_bytes == 0
    leftovers = list(store._tmp_dir().glob("*.tmp")) if store._tmp_dir().exists() else []
    assert leftovers == []


async def test_writes_stop_once_the_byte_budget_is_spent(tmp_path: Path) -> None:
    """El temporal nunca pasa del tope, aunque lleguen trozos de más en más."""
    root = tmp_path / "artifacts"
    settings = Settings(_env_file=None, artifacts_dir=str(root), artifacts_max_bytes=10)
    store = ArtifactStore(settings)
    key = sha256_key(b"chunked budget")
    writer = store.open_writer(key, _IDENTITY)
    try:
        highest = 0
        for _ in range(10):
            await writer.write(b"abcd")
            highest = max(highest, writer._size)
            assert writer._size <= settings.artifacts_max_bytes
        assert highest == 8
    finally:
        await writer.abort()
    assert store._inflight_bytes == 0
    assert await store.open_verified(key, _IDENTITY) is None


async def test_concurrent_publications_never_exceed_the_byte_cap(tmp_path: Path) -> None:
    """Varias descargas a la vez no pasan juntas del tope de bytes."""
    cap = 4096
    settings = Settings(
        _env_file=None, artifacts_dir=str(tmp_path / "artifacts"), artifacts_max_bytes=cap
    )
    store = ArtifactStore(settings)
    payloads = [bytes([index]) * (cap // 2) for index in range(6)]

    await asyncio.gather(
        *(commit(store, sha256_key(payload), _IDENTITY, payload) for payload in payloads)
    )

    assert store._occupied() <= cap
    assert store._inflight_bytes == 0


async def test_an_unreadable_tmp_dir_does_not_abort_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, logs: list[EventDict]
) -> None:
    """Un ``.tmp`` que no se puede enumerar se registra y no aborta el arranque."""
    root = tmp_path / "artifacts"
    (root / ".tmp").mkdir(parents=True)
    original = Path.iterdir

    def explode(self: Path) -> Iterator[Path]:
        if self.name == ".tmp":
            raise PermissionError("permission denied")
        return original(self)

    monkeypatch.setattr(Path, "iterdir", explode)

    store = ArtifactStore(Settings(_env_file=None, artifacts_dir=str(root)))

    assert store._root == root
    assert any(
        event["event"] == "artifact_cache.write_failed" and event.get("operation") == "cleanup"
        for event in logs
    )


async def test_discard_after_growth_recomputes_instead_of_going_negative(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """Un archivo que creció en disco se descarta y la cuenta se recalcula, no baja de cero."""
    root = tmp_path / "artifacts"
    data = b"a" * 120
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)
    entry_path(root, key).write_bytes(data + b"b" * 80)

    assert await store.open_verified(key, _IDENTITY) is None

    assert not entry_path(root, key).exists()
    assert store._occupied() >= 0
    assert store._occupied() == 0


async def test_discard_after_a_failed_unlink_keeps_the_true_disk_usage(
    store: ArtifactStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Si el ``unlink`` falla, la cuenta refleja los bytes que siguen en disco."""
    root = tmp_path / "artifacts"
    data = b"a" * 120
    key = sha256_key(data)
    await commit(store, key, _IDENTITY, data)
    entry = entry_path(root, key)
    digest = key.partition(":")[2]
    original_unlink = Path.unlink

    def deny(self: Path, missing_ok: bool = False) -> None:
        if self.name == digest:
            raise PermissionError("permission denied")
        original_unlink(self, missing_ok)

    monkeypatch.setattr(Path, "unlink", deny)
    entry.write_bytes(data + b"b" * 80)

    assert await store.open_verified(key, _IDENTITY) is None

    assert entry.exists()
    assert entry.stat().st_size == 200
    assert store._occupied() == 200


async def test_commit_cancelled_mid_publish_releases_reservation_and_temp(
    store: ArtifactStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelación durante ``commit`` libera la reserva y limpia el temporal."""
    data = b"commit-cancel-test" * 100
    key = sha256_key(data)
    identity = "npm:test:cancel-1.0.0.tgz"

    async def cancelling_publish(self: ArtifactWriter) -> bool:
        handle = self._handle
        if handle is not None:
            await asyncio.to_thread(handle.close)
        raise asyncio.CancelledError

    monkeypatch.setattr(ArtifactWriter, "_publish", cancelling_publish)

    writer = store.open_writer(key, identity)
    await writer.write(data)
    assert writer._reserved == len(data)
    assert store._inflight_bytes == len(data)

    with pytest.raises(asyncio.CancelledError):
        await writer.commit()

    assert store._inflight_bytes == 0
    assert writer._reserved == 0
    assert not writer._published

    await writer.abort()
    assert store._inflight_bytes == 0
    leftovers = list(store._tmp_dir().glob("*.tmp")) if store._tmp_dir().exists() else []
    assert leftovers == []


async def test_reserve_scan_error_is_swallowed(
    store: ArtifactStore, logs: list[EventDict], monkeypatch: pytest.MonkeyPatch
) -> None:
    """OSError durante _scan en _try_reserve no escapa del writer."""
    data = b"reserve-scan-error"
    key = sha256_key(data)
    identity = "npm:test:scan-error-1.0.0.tgz"

    def explode_scan(self: ArtifactStore) -> int:
        raise OSError("permission denied during rglob")

    monkeypatch.setattr(ArtifactStore, "_scan", explode_scan)

    writer = store.open_writer(key, identity)
    await writer.write(data)
    await writer.commit()
    await writer.abort()

    assert writer._failed
    assert store._inflight_bytes == 0
    failed = [e for e in logs if e["event"] == "artifact_cache.write_failed"]
    assert any(e.get("operation") == "reserve" for e in failed)
    leftovers = list(store._tmp_dir().glob("*.tmp")) if store._tmp_dir().exists() else []
    assert leftovers == []


async def test_download_cancel_during_commit_keeps_writer_ownership(
    store: ArtifactStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelación durante commit mantiene escritor, libera inflight y limpia temp."""
    data = b"download-cancel-commit" * 50
    key = sha256_key(data)
    identity = "npm:test:download-cancel-1.0.0.tgz"

    async def cancelling_commit(self: ArtifactWriter) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(ArtifactWriter, "commit", cancelling_commit)

    writer = store.open_writer(key, identity)
    await writer.write(data)
    assert writer._reserved == len(data)
    assert store._inflight_bytes == len(data)

    url = httpx.URL("https://example.com/artifact.tgz")
    request = httpx.Request("GET", url)
    response = httpx.Response(200, request=request)
    settings = Settings(_env_file=None)
    download = UpstreamDownload(response, url, None, "sha256", settings, writer=writer)

    with pytest.raises(asyncio.CancelledError):
        await download._commit_writer()

    assert download._writer is not None
    await download.abort_writer()

    assert store._inflight_bytes == 0
    leftovers = list(store._tmp_dir().glob("*.tmp")) if store._tmp_dir().exists() else []
    assert leftovers == []
