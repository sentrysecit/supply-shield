"""Pruebas de ArtifactStore (cache/artifacts.py)."""

from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from urllib.parse import unquote

import pytest

from supply_shield.cache.artifacts import ArtifactStore
from supply_shield.config import Settings

_IDENTITY = "npm:@scope/pkg/-/pkg-1.0.0.tgz"
_OTHER_IDENTITY = "npm:@scope/other/-/other-2.0.0.tgz"
_SLICE = 4096


@pytest.fixture
def store(tmp_path: Path) -> ArtifactStore:
    """Almacén sobre un directorio que todavía no existe: crearlo es solo del escritor."""
    settings = Settings(_env_file=None, artifacts_dir=str(tmp_path / "artifacts"))
    return ArtifactStore(settings)


def sha256_key(data: bytes) -> str:
    """Clave ``sha256:<hex>`` de ``data``."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def entry_path(root: Path, key: str) -> Path:
    """Ruta esperada de la entrada dentro de la raíz del almacén."""
    _, _, digest = key.partition(":")
    return root / "sha256" / digest[:2] / digest


async def commit(
    store: ArtifactStore,
    key: str,
    identity: str = _IDENTITY,
    data: bytes = b"artifact bytes for the store",
) -> None:
    """Pasa ``data`` por un escritor y lo publica."""
    async with store.open_writer(key, identity) as writer:
        for start in range(0, len(data), _SLICE):
            await writer.write(data[start : start + _SLICE])
        await writer.commit()


async def read_verified(store: ArtifactStore, key: str, identity: str) -> bytes | None:
    """Abre el artefacto verificado y devuelve su contenido, o ``None``."""
    artifact = await store.open_verified(key, identity)
    if artifact is None:
        return None
    try:
        return b"".join([chunk async for chunk in artifact.iter_chunks()])
    finally:
        await artifact.close()


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        ("../../etc/passwd", r"must be '<algorithm>"),
        ("sha256:../x", r"must be 64 lowercase hex"),
        ("sha256:" + "0" * 63, r"must be 64 lowercase hex"),
        ("sha256:" + "0" * 65, r"must be 64 lowercase hex"),
        ("sha256:" + "A" * 64, r"must be 64 lowercase hex"),
        ("sha256:" + "0" * 64 + ":extra", r"must be 64 lowercase hex"),
        ("md5:" + "0" * 32, r"must be one of sha256, sha512"),
        ("sha1:" + "0" * 40, r"must be one of sha256, sha512"),
        ("sha512:" + "0" * 64, r"must be 128 lowercase hex"),
        ("sha256:", r"must be 64 lowercase hex"),
        ("", r"must be '<algorithm>"),
    ],
)
async def test_invalid_key_raises_before_touching_the_filesystem(
    store: ArtifactStore, tmp_path: Path, key: str, reason: str
) -> None:
    """Una clave que no es ``<algo>:<hex minúsculas>`` falla sin crear nada."""
    root = tmp_path / "artifacts"

    with pytest.raises(ValueError, match=reason):
        await store.open_verified(key, _IDENTITY)
    with pytest.raises(ValueError, match=reason):
        store.open_writer(key, _IDENTITY)

    assert not root.exists()


async def test_write_commit_and_read_back(store: ArtifactStore) -> None:
    """Lo que se publica se lee tal cual, con la misma identidad."""
    data = b"artifact bytes for the store"
    key = sha256_key(data)

    async with store.open_writer(key, _IDENTITY) as writer:
        await writer.write(data)
        await writer.commit()
    stored = await read_verified(store, key, _IDENTITY)

    assert stored is not None
    assert hashlib.sha256(stored).hexdigest() == hashlib.sha256(data).hexdigest()


async def test_entry_lives_under_algorithm_and_digest_prefix(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """La ruta derivada es ``<root>/<algo>/<dos hex>/<hex>`` más su sidecar ``.ids``."""
    data = b"path shape"
    digest = hashlib.sha256(data).hexdigest()
    key = f"sha256:{digest}"

    await commit(store, key, data=data)

    entry = tmp_path / "artifacts" / "sha256" / digest[:2] / digest
    assert entry.read_bytes() == data
    sidecar = (entry.with_name(f"{digest}.ids")).read_text()
    assert [unquote(line) for line in sidecar.splitlines()] == [_IDENTITY]


async def test_open_verified_requires_the_identity_of_the_decision(
    store: ArtifactStore,
) -> None:
    """El mismo digest servido con otra identidad es un fallo: nadie más lo autorizó."""
    data = b"identity binding"
    key = sha256_key(data)
    await commit(store, key, data=data)

    assert await store.open_verified(key, _OTHER_IDENTITY) is None


async def test_second_identity_is_accepted_after_its_own_commit(store: ArtifactStore) -> None:
    """Una segunda descarga autorizada por otra identidad amplía el sidecar."""
    data = b"two identities"
    key = sha256_key(data)
    await commit(store, key, data=data)

    await commit(store, key, _OTHER_IDENTITY, data=data)

    assert await read_verified(store, key, _IDENTITY) == data
    assert await read_verified(store, key, _OTHER_IDENTITY) == data


async def test_flipped_byte_on_disk_is_not_served_and_the_file_is_removed(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """Un archivo manipulado en disco se detecta, se borra y no se sirve."""
    data = b"tamper me"
    key = sha256_key(data)
    await commit(store, key, data=data)
    entry = entry_path(tmp_path / "artifacts", key)

    entry.write_bytes(b"tamper me!")

    assert await store.open_verified(key, _IDENTITY) is None
    assert not entry.exists()
    assert not entry.with_name(entry.name + ".ids").exists()


async def test_missing_key_creates_no_directory(store: ArtifactStore, tmp_path: Path) -> None:
    """Leer una clave ausenta no crea el directorio raíz ni sus subdirectorios."""
    result = await store.open_verified(sha256_key(b"never stored"), _IDENTITY)

    assert result is None
    assert not (tmp_path / "artifacts").exists()


async def test_abort_leaves_nothing(store: ArtifactStore, tmp_path: Path) -> None:
    """Abortar borra el temporal y no publica nada."""
    root = tmp_path / "artifacts"
    async with store.open_writer(sha256_key(b"aborted"), _IDENTITY) as writer:
        await writer.write(b"half an artifact")
        await writer.abort()

    assert await store.open_verified(sha256_key(b"aborted"), _IDENTITY) is None
    assert list(root.rglob("*")) == []


async def test_leaving_the_context_without_commit_aborts(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """Salir del contexto sin confirmar descarta el temporal."""
    root = tmp_path / "artifacts"
    async with store.open_writer(sha256_key(b"left open"), _IDENTITY) as writer:
        await writer.write(b"never committed")

    assert list(root.rglob("*")) == []


async def test_writer_over_the_cap_commits_nothing(store: ArtifactStore, tmp_path: Path) -> None:
    """Un artefacto que pasa el tope se descarta en silencio."""
    settings = Settings(
        _env_file=None, artifacts_dir=str(tmp_path / "capped"), artifacts_max_bytes=1024
    )
    capped = ArtifactStore(settings)
    data = b"x" * 2048

    async with capped.open_writer(sha256_key(data), _IDENTITY) as writer:
        await writer.write(data)
        await writer.commit()

    assert await capped.open_verified(sha256_key(data), _IDENTITY) is None
    assert not (tmp_path / "capped").exists() or list((tmp_path / "capped").rglob("sha256")) == []


async def test_cap_counts_the_bytes_already_stored(store: ArtifactStore, tmp_path: Path) -> None:
    """El tope suma lo ya guardado: otro proceso sobre la misma raíz lo respeta."""
    root = tmp_path / "shared"
    settings = Settings(_env_file=None, artifacts_dir=str(root), artifacts_max_bytes=200)
    first = ArtifactStore(settings)
    second = ArtifactStore(settings)
    small = b"a" * 120
    other = b"b" * 120

    await commit(first, sha256_key(small), data=small)

    await commit(second, sha256_key(other), data=other)

    assert await read_verified(first, sha256_key(small), _IDENTITY) == small
    assert await read_verified(second, sha256_key(other), _IDENTITY) is None


async def test_two_writers_for_one_key_leave_exactly_one_file(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """Dos escritores de la misma clave dejan un solo archivo final y ningún temporal."""
    root = tmp_path / "artifacts"
    data = b"the same content twice"
    key = sha256_key(data)
    writer = store.open_writer(key, _IDENTITY)
    other = store.open_writer(key, _OTHER_IDENTITY)

    async with writer as first:
        await first.write(data)
        await first.commit()
    async with other as second:
        await second.write(data)
        await second.commit()

    entries = list(root.rglob("*"))
    final = [
        path
        for path in entries
        if path.is_file() and path.parent.name != ".tmp" and not path.name.endswith(".ids")
    ]
    assert [path.name for path in final] == [key.partition(":")[2]]
    assert not [path for path in entries if path.parent.name == ".tmp"]
    assert await read_verified(store, key, _OTHER_IDENTITY) == data


async def test_stale_temporaries_are_removed_at_construction(tmp_path: Path) -> None:
    """Los temporales de una ejecución anterior se borran al construir el almacén."""
    root = tmp_path / "artifacts"
    tmp_dir = root / ".tmp"
    tmp_dir.mkdir(parents=True)
    stale = tmp_dir / "deadbeef.tmp"
    stale.write_bytes(b"interrupted download")

    ArtifactStore(Settings(_env_file=None, artifacts_dir=str(root)))

    assert not stale.exists()
    assert not tmp_dir.exists()


async def test_size_and_chunks_of_the_served_artifact(store: ArtifactStore) -> None:
    """El artefacto servido expone su tamaño y se lee completo."""
    data = b"size and chunks"
    key = sha256_key(data)
    await commit(store, key, data=data)

    artifact = await store.open_verified(key, _IDENTITY)

    assert artifact is not None
    assert artifact.size == len(data)
    chunks = [chunk async for chunk in artifact.iter_chunks()]
    assert chunks == [data]
    await artifact.close()


async def test_sha512_keys_are_supported(store: ArtifactStore) -> None:
    """Una clave sha512 se guarda bajo su propio directorio de algoritmo."""
    data = b"sha512 artifact"
    digest = hashlib.sha512(data).hexdigest()
    key = f"sha512:{digest}"
    await commit(store, key, data=data)

    assert await read_verified(store, key, _IDENTITY) == data


async def test_corrupt_entry_is_repaired_by_the_next_commit(
    store: ArtifactStore, tmp_path: Path
) -> None:
    """Tras descartar un archivo corrupto, una descarga nueva lo vuelve a publicar."""
    data = b"repair me"
    key = sha256_key(data)
    await commit(store, key, data=data)
    entry_path(tmp_path / "artifacts", key).write_bytes(b"corrupted on purpose")

    assert await store.open_verified(key, _IDENTITY) is None

    await commit(store, key, data=data)

    assert await read_verified(store, key, _IDENTITY) == data


@pytest.mark.asyncio
async def test_write_offloads_reserve_off_event_loop(store: ArtifactStore) -> None:
    """write no ejecuta _try_reserve en el event loop: _scan no bloquea el loop."""
    loop_ident = threading.get_ident()
    seen: dict[str, int] = {}

    class _EspiaStore(ArtifactStore):
        def _try_reserve(self, delta: int) -> bool:
            seen["ident"] = threading.get_ident()
            return super()._try_reserve(delta)

    espia = _EspiaStore(Settings(_env_file=None, artifacts_dir=str(store._root)))
    key = sha256_key(b"data")
    async with espia.open_writer(key, _IDENTITY) as writer:
        await writer.write(b"data")
    assert seen["ident"] != loop_ident
