"""Cliente HTTP de la base de vulnerabilidades OSV.dev.

La consulta por lotes devuelve ids de avisos y, si hace falta, más páginas. Cada
id se pide completo, porque el lote no trae el vector CVSS ni las versiones
corregidas.
"""

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from urllib.parse import quote
from weakref import WeakKeyDictionary

import httpx
import structlog
from packaging.version import InvalidVersion, Version

from supply_shield.analyzers.vulnerabilities.ranges import affects_version
from supply_shield.config import Settings
from supply_shield.core.enums import Ecosystem
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.request_context import RequestContext

logger = structlog.get_logger(__name__)

_OSV_ECOSYSTEM: dict[Ecosystem, str] = {
    Ecosystem.NPM: "npm",
    Ecosystem.PYPI: "PyPI",
}
_ADVISORY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HTTP_OK = 200
_REDIRECT_LOWER = 300
_REDIRECT_UPPER = 400
_RETRYABLE_CLIENT_STATUS = 429
_SERVER_ERROR = 500
_HTTP_PORT = 80
_HTTPS_PORT = 443
_MAX_PAGES = 20
_QUERY_BATCH_LIMIT = 1000
_MIN_WARM_VERSIONS = 2
_PACKAGE_RANGES = frozenset({"SEMVER", "ECOSYSTEM"})


def build_osv_http_client(settings: Settings) -> httpx.AsyncClient:
    """Cliente HTTP de OSV cuyo pool no vence antes que la consulta.

    El tamaño es ``osv_max_concurrency``: no se abren más conexiones de las
    que el cliente ya se permite usar, y quien espera un hueco aguanta lo
    mismo que la petición. El pool por defecto vence a los cinco segundos y
    esa espera se vería como una caída de OSV.
    """
    timeout = settings.osv_timeout_seconds
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        limits=httpx.Limits(
            max_connections=settings.osv_max_concurrency,
            max_keepalive_connections=settings.osv_max_concurrency,
        ),
    )


class OsvError(Exception):
    """No se pudo consultar OSV.

    Una lista vacía de avisos significa que el paquete no tiene avisos publicados.
    Este error significa que la fuente falló, y quien llama no debe tratarlo como
    un resultado limpio.
    """


@dataclass(frozen=True, slots=True)
class OsvAdvisory:
    """Campos de un aviso de OSV que necesita el detector de vulnerabilidades."""

    id: str
    aliases: tuple[str, ...]
    summary: str
    details: str
    reference_urls: tuple[str, ...]
    fixed_in: tuple[str, ...]
    vectors: tuple[tuple[str, str], ...]
    ecosystem_severity: str | None
    withdrawn: str | None = None


@dataclass(frozen=True, slots=True)
class OsvLookup:
    """Avisos confirmados y los ids cuyo detalle no se pudo descargar.

    ``failed_ids`` son ids que el lote ya había listado. Cada detector decide
    si ese fallo le importa: un GHSA que no descarga no deja incompleto al
    detector de malware, y al revés. ``complete`` es falso cuando falló alguno.
    """

    advisories: tuple[OsvAdvisory, ...]
    failed_ids: tuple[str, ...] = ()
    query_failed: bool = False

    @property
    def complete(self) -> bool:
        """True cuando la consulta y todos los detalles terminaron."""
        return not self.failed_ids and not self.query_failed


@dataclass(frozen=True, slots=True)
class _QueryManyResult:
    """IDs por paquete e índices cuyas consultas pública y local fallaron."""

    identifiers: list[list[str]]
    failed_public: frozenset[int]
    failed_local: frozenset[int]


class OsvClient:
    """Consulta en OSV los avisos que afectan a un paquete.

    ``advisories_for`` pide una versión. ``warm`` pide el nombre una vez y
    reparte esos avisos entre las versiones de un packument.
    """

    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        self._http = http
        self._settings = settings
        self._origin = _origin(settings.osv_base_url)
        self._lock = asyncio.Lock()
        self._lookups: WeakKeyDictionary[
            RequestContext,
            dict[tuple[str, str, str | None], asyncio.Task[OsvLookup]],
        ] = WeakKeyDictionary()

    async def advisories_for(
        self,
        package: PackageRef,
        *,
        context: RequestContext | None = None,
        omit_version: bool = False,
    ) -> OsvLookup:
        """Avisos que OSV reporta para este paquete, en el orden en que los devolvió.

        Sin versión y con ``omit_version`` en falso no consulta: el detector de
        vulnerabilidades no puede calificar "todas las versiones". Con
        ``omit_version`` la consulta va solo por nombre, que es lo que necesita
        el malware (un ``MAL-`` con ``introduced: 0`` afecta a cualquier versión).

        Si ``context`` viene, la misma petición reutiliza el resultado. Los dos
        detectores comparten así una sola ida a OSV por paquete.

        Raises:
            OsvError: OSV agotó el tiempo, devolvió un error, paginó de más o
                envió un documento ilegible en la consulta por lotes.
        """
        if package.version is None and not omit_version:
            return OsvLookup(())
        if context is None:
            return await self._load(package, omit_version=omit_version)
        return await self._memoized(package, context, omit_version=omit_version)

    async def warm(self, packages: Sequence[PackageRef], context: RequestContext) -> None:
        """Deja listos los avisos de varias versiones con una consulta por paquete.

        La metadata trae todas las versiones publicadas. Pedir cada una por
        separado llena el pool y el proxy las trata como fallo del detector de
        malware. Aquí se pide el paquete por nombre, se aplican los rangos en
        memoria y solo las versiones cuyo rango no se puede leer se confirman
        en un lote.
        """
        groups: dict[tuple[str, str], list[PackageRef]] = {}
        for package in packages:
            if package.version is None:
                continue
            key = (package.ecosystem.value, package.registry_name)
            groups.setdefault(key, []).append(package)
        for members in groups.values():
            if len(members) < _MIN_WARM_VERSIONS:
                continue
            await self._warm_group(members, context)

    async def _warm_group(self, packages: list[PackageRef], context: RequestContext) -> None:
        pending = await self._unseen(context, packages)
        if len(pending) < _MIN_WARM_VERSIONS:
            return
        try:
            identifiers = await self._query_ids(pending[0], omit_version=True)
            documents, failed = await self._download_documents(identifiers)
        except OsvError as error:
            await self._remember_error(context, pending, str(error))
            return
        ready: list[tuple[PackageRef, OsvLookup]] = []
        unsure: list[PackageRef] = []
        for package in pending:
            lookup = _lookup_for_version(package, identifiers, documents, failed)
            if lookup is None:
                unsure.append(package)
            else:
                ready.append((package, lookup))
        await self._remember(context, ready)
        if not unsure:
            return
        logger.info(
            "osv_warm_version_batch",
            package=unsure[0].registry_name,
            ecosystem=unsure[0].ecosystem.value,
            versions=len(unsure),
        )
        await self._warm_versions(unsure, context)

    async def _warm_versions(self, packages: list[PackageRef], context: RequestContext) -> None:
        try:
            query_result = await self._query_many(packages)
            per_version = query_result.identifiers
            unique = list(dict.fromkeys(advisory_id for ids in per_version for advisory_id in ids))
            documents, failed = await self._download_documents(unique)
        except OsvError as error:
            await self._remember_error(context, packages, str(error))
            return
        by_id = {
            advisory_id: document
            for advisory_id, document in zip(unique, documents, strict=True)
            if document is not None
        }
        failed_ids = {advisory_id for advisory_id in failed if advisory_id is not None}
        ready: list[tuple[PackageRef, OsvLookup]] = []
        for index, (package, identifiers) in enumerate(zip(packages, per_version, strict=True)):
            lookup = _lookup_from_ids(package, identifiers, by_id, failed_ids)
            if index in query_result.failed_local or index in query_result.failed_public:
                lookup = replace(lookup, query_failed=True)
            ready.append((package, lookup))
        await self._remember(context, ready)

    async def _unseen(
        self,
        context: RequestContext,
        packages: Sequence[PackageRef],
    ) -> list[PackageRef]:
        async with self._lock:
            bucket = self._lookups.get(context) or {}
            return [
                package
                for package in packages
                if (
                    package.ecosystem.value,
                    package.registry_name,
                    package.version,
                )
                not in bucket
            ]

    async def _remember(
        self,
        context: RequestContext,
        items: Sequence[tuple[PackageRef, OsvLookup]],
    ) -> None:
        async with self._lock:
            bucket = self._lookups.get(context)
            if bucket is None:
                bucket = {}
                self._lookups[context] = bucket
            for package, lookup in items:
                key = (package.ecosystem.value, package.registry_name, package.version)
                if key not in bucket:
                    bucket[key] = asyncio.create_task(_return_lookup(lookup))

    async def _remember_error(
        self,
        context: RequestContext,
        packages: Sequence[PackageRef],
        message: str,
    ) -> None:
        async with self._lock:
            bucket = self._lookups.get(context)
            if bucket is None:
                bucket = {}
                self._lookups[context] = bucket
            for package in packages:
                key = (package.ecosystem.value, package.registry_name, package.version)
                if key not in bucket:
                    bucket[key] = asyncio.create_task(_raise_osv(message))

    async def _memoized(
        self,
        package: PackageRef,
        context: RequestContext,
        *,
        omit_version: bool,
    ) -> OsvLookup:
        key = (
            package.ecosystem.value,
            package.registry_name,
            None if omit_version else package.version,
        )
        async with self._lock:
            bucket = self._lookups.get(context)
            if bucket is None:
                bucket = {}
                self._lookups[context] = bucket
            task = bucket.get(key)
            if task is None:
                task = asyncio.create_task(self._load(package, omit_version=omit_version))
                bucket[key] = task
        # Cancelar un detector no debe cancelar la consulta que el otro todavía espera.
        return await asyncio.shield(task)

    async def _load(self, package: PackageRef, *, omit_version: bool) -> OsvLookup:
        if omit_version:
            identifiers = await self._query_ids(package, omit_version=True)
        else:
            query_result = await self._query_many([package])
            identifiers = query_result.identifiers[0]
            lookup = await self._fetch_advisories(package, identifiers)
            if 0 in query_result.failed_public or 0 in query_result.failed_local:
                return replace(lookup, query_failed=True)
            return lookup
        return await self._fetch_advisories(package, identifiers)

    async def _query_ids(self, package: PackageRef, *, omit_version: bool) -> list[str]:
        token: str | None = None
        seen: set[str] = set()
        identifiers: list[str] = []
        for _ in range(_MAX_PAGES):
            payload = await self._post_json(
                "/v1/querybatch",
                _query_body(package, token, omit_version=omit_version),
            )
            page = _first_page(payload)
            identifiers.extend(_page_ids(page))
            token = _next_page_token(page)
            if token is None:
                return list(dict.fromkeys(identifiers))
            if token in seen:
                raise OsvError("OSV querybatch repeated a page token")
            seen.add(token)
        raise OsvError("OSV querybatch pagination did not finish")

    async def _query_many(self, packages: Sequence[PackageRef]) -> _QueryManyResult:
        """Combina avisos públicos y locales sin perder los IDs públicos ya recibidos."""
        identifiers: list[list[str]] = [[] for _ in packages]
        failed_public: set[int] = set()
        failed_local: set[int] = set()

        local_indices: list[int] = []
        non_local_indices: list[int] = []
        for index, package in enumerate(packages):
            is_local = (
                package.ecosystem is Ecosystem.PYPI
                and _query_version(package.version) != package.version
            )
            if is_local:
                local_indices.append(index)
            else:
                non_local_indices.append(index)

        async def run_non_local() -> None:
            for start in range(0, len(non_local_indices), _QUERY_BATCH_LIMIT):
                chunk_indices = non_local_indices[start : start + _QUERY_BATCH_LIMIT]
                chunk = [packages[i] for i in chunk_indices]
                pages = await self._query_chunk(chunk)
                for offset, page_ids in enumerate(pages):
                    identifiers[chunk_indices[offset]] = page_ids

        async def run_local_public() -> None:
            if not local_indices:
                return
            for start in range(0, len(local_indices), _QUERY_BATCH_LIMIT):
                chunk_indices = local_indices[start : start + _QUERY_BATCH_LIMIT]
                chunk = [packages[i] for i in chunk_indices]
                try:
                    pages = await self._query_chunk(chunk)
                    for offset, page_ids in enumerate(pages):
                        idx = chunk_indices[offset]
                        identifiers[idx] = list(dict.fromkeys([*identifiers[idx], *page_ids]))
                except OsvError as error:
                    logger.warning(
                        "osv_local_public_query_failed",
                        package=chunk[0].registry_name,
                        versions=[p.version for p in chunk],
                        reason=str(error),
                    )
                    failed_public.update(chunk_indices)

        async def run_local_exact() -> None:
            if not local_indices:
                return
            for start in range(0, len(local_indices), _QUERY_BATCH_LIMIT):
                chunk_indices = local_indices[start : start + _QUERY_BATCH_LIMIT]
                chunk = [packages[i] for i in chunk_indices]
                try:
                    pages = await self._query_chunk(chunk, preserve_local=True)
                    for offset, page_ids in enumerate(pages):
                        idx = chunk_indices[offset]
                        identifiers[idx] = list(dict.fromkeys([*identifiers[idx], *page_ids]))
                except OsvError as error:
                    logger.warning(
                        "osv_local_query_failed",
                        package=chunk[0].registry_name,
                        versions=[p.version for p in chunk],
                        reason=str(error),
                    )
                    failed_local.update(chunk_indices)

        await asyncio.gather(run_non_local(), run_local_public(), run_local_exact())

        return _QueryManyResult(identifiers, frozenset(failed_public), frozenset(failed_local))

    async def _query_chunk(
        self,
        packages: Sequence[PackageRef],
        preserve_local: bool = False,
    ) -> list[list[str]]:
        identifiers: list[list[str]] = [[] for _ in packages]
        pending = list(range(len(packages)))
        tokens: list[str | None] = [None] * len(packages)
        seen: list[set[str]] = [set() for _ in packages]
        for _ in range(_MAX_PAGES):
            if not pending:
                return identifiers
            payload = await self._post_json(
                "/v1/querybatch",
                _batch_body(packages, pending, tokens, preserve_local=preserve_local),
            )
            results = payload.get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                raise OsvError("OSV querybatch response has no results")
            next_pending: list[int] = []
            for offset, index in enumerate(pending):
                page = _as_dict(results[offset])
                if page is None:
                    raise OsvError("OSV querybatch result is not an object")
                identifiers[index].extend(_page_ids(page))
                token = _next_page_token(page)
                if token is None:
                    continue
                if token in seen[index]:
                    raise OsvError("OSV querybatch repeated a page token")
                seen[index].add(token)
                tokens[index] = token
                next_pending.append(index)
            pending = next_pending
        raise OsvError("OSV querybatch pagination did not finish")

    async def _fetch_advisories(
        self,
        package: PackageRef,
        identifiers: list[str],
    ) -> OsvLookup:
        if not identifiers:
            return OsvLookup(())
        documents, failed = await self._download_documents(identifiers)
        return _lookup_from_download(package, identifiers, documents, failed)

    async def _download_documents(
        self,
        identifiers: list[str],
    ) -> tuple[list[dict[str, object] | None], list[str | None]]:
        ordered: list[dict[str, object] | None] = [None] * len(identifiers)
        failed: list[str | None] = [None] * len(identifiers)
        if not identifiers:
            return ordered, failed
        semaphore = asyncio.Semaphore(self._settings.osv_max_concurrency)

        async def fetch(index: int, advisory_id: str) -> None:
            async with semaphore:
                try:
                    ordered[index] = await self._get_json(
                        f"/v1/vulns/{quote(advisory_id, safe='')}"
                    )
                except OsvError:
                    failed[index] = advisory_id
                    logger.warning("osv_advisory_fetch_failed", advisory_id=advisory_id)

        async with asyncio.TaskGroup() as group:
            for index, advisory_id in enumerate(identifiers):
                group.create_task(fetch(index, advisory_id))
        return ordered, failed

    async def _post_json(self, path: str, body: dict[str, object]) -> dict[str, object]:
        return await self._request("POST", path, json_body=body)

    async def _get_json(self, path: str) -> dict[str, object]:
        return await self._request("GET", path, json_body=None)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, object] | None,
    ) -> dict[str, object]:
        url = f"{self._origin}{path}"
        max_retries = self._settings.osv_max_retries
        attempt = 0
        while True:
            try:
                response = await self._http.request(
                    method,
                    url,
                    json=json_body,
                    timeout=self._settings.osv_timeout_seconds,
                    follow_redirects=False,
                )
            except httpx.InvalidURL as error:
                raise OsvError(f"OSV {method} {path} failed") from error
            except httpx.TransportError as error:
                if attempt >= max_retries:
                    raise OsvError(f"OSV {method} {path} failed") from error
                await self._retry(path, attempt, type(error).__name__)
                attempt += 1
                continue

            if _REDIRECT_LOWER <= response.status_code < _REDIRECT_UPPER:
                raise OsvError(f"OSV redirect {response.status_code} from {path} is not followed")

            retryable = (
                response.status_code == _RETRYABLE_CLIENT_STATUS
                or response.status_code >= _SERVER_ERROR
            )
            if retryable and attempt < max_retries:
                await self._retry(path, attempt, f"HTTP {response.status_code}")
                attempt += 1
                continue
            if response.status_code != _HTTP_OK:
                raise OsvError(f"OSV {method} {path} failed with HTTP {response.status_code}")
            return _json_object(response, method, path)

    async def _retry(self, path: str, attempt: int, reason: str) -> None:
        delay = self._settings.osv_backoff_factor * (1 << attempt)
        logger.warning("osv_retry", path=path, attempt=attempt + 1, delay=delay, reason=reason)
        await asyncio.sleep(delay)


def _origin(base_url: str) -> str:
    parsed = httpx.URL(base_url)
    host = parsed.host
    if parsed.scheme not in {"http", "https"} or parsed.userinfo or not host:
        raise OsvError(f"OSV base URL {base_url!r} is not an HTTP(S) origin")
    if ":" in host:
        host = f"[{host}]"
    port = ""
    if parsed.port is not None and not (
        (parsed.scheme == "https" and parsed.port == _HTTPS_PORT)
        or (parsed.scheme == "http" and parsed.port == _HTTP_PORT)
    ):
        port = f":{parsed.port}"
    return f"{parsed.scheme}://{host}{port}"


def _query_version(version: str | None) -> str | None:
    """Consulta la release pública cuando la versión tiene una etiqueta local."""
    if version is None:
        return None
    try:
        parsed = Version(version)
    except InvalidVersion:
        return version
    return parsed.public if parsed.local is not None else version


def _one_query(
    package: PackageRef,
    page_token: str | None,
    *,
    omit_version: bool,
    preserve_local: bool = False,
) -> dict[str, object]:
    query: dict[str, object] = {
        "package": {
            "name": package.registry_name,
            "ecosystem": _OSV_ECOSYSTEM[package.ecosystem],
        },
    }
    if not omit_version:
        query["version"] = (
            _query_version(package.version)
            if package.ecosystem is Ecosystem.PYPI and not preserve_local
            else package.version
        )
    if page_token is not None:
        query["page_token"] = page_token
    return query


def _query_body(
    package: PackageRef,
    page_token: str | None,
    *,
    omit_version: bool,
) -> dict[str, object]:
    return {"queries": [_one_query(package, page_token, omit_version=omit_version)]}


def _batch_body(
    packages: Sequence[PackageRef],
    pending: Sequence[int],
    tokens: Sequence[str | None],
    *,
    preserve_local: bool = False,
) -> dict[str, object]:
    queries = [
        _one_query(
            packages[index],
            tokens[index],
            omit_version=False,
            preserve_local=preserve_local,
        )
        for index in pending
    ]
    return {"queries": queries}


async def _return_lookup(lookup: OsvLookup) -> OsvLookup:
    return lookup


async def _raise_osv(message: str) -> OsvLookup:
    raise OsvError(message)


def _lookup_for_version(
    package: PackageRef,
    identifiers: list[str],
    documents: list[dict[str, object] | None],
    failed: list[str | None],
) -> OsvLookup | None:
    """Avisos que cubren esta versión. ``None`` si algún rango no se puede leer."""
    version = package.version
    if version is None:
        return None
    advisories: list[OsvAdvisory] = []
    failed_ids: list[str] = []
    for index, advisory_id in enumerate(identifiers):
        missed = failed[index]
        if missed is not None:
            failed_ids.append(missed)
            continue
        document = documents[index]
        if document is None:
            failed_ids.append(advisory_id)
            continue
        covered = affects_version(
            document,
            name=package.name,
            ecosystem=_OSV_ECOSYSTEM[package.ecosystem],
            version=version,
        )
        if covered is None:
            return None
        if not covered:
            continue
        parsed = _parsed_advisory(document, package, advisory_id)
        if parsed is None:
            failed_ids.append(advisory_id)
            continue
        advisories.append(parsed)
    return OsvLookup(tuple(advisories), tuple(failed_ids))


def _lookup_from_download(
    package: PackageRef,
    identifiers: list[str],
    documents: list[dict[str, object] | None],
    failed: list[str | None],
) -> OsvLookup:
    advisories: list[OsvAdvisory] = []
    failed_ids: list[str] = []
    for index, advisory_id in enumerate(identifiers):
        missed = failed[index]
        if missed is not None:
            failed_ids.append(missed)
            continue
        document = documents[index]
        if document is None:
            failed_ids.append(advisory_id)
            continue
        parsed = _parsed_advisory(document, package, advisory_id)
        if parsed is None:
            failed_ids.append(advisory_id)
            continue
        advisories.append(parsed)
    return OsvLookup(tuple(advisories), tuple(failed_ids))


def _lookup_from_ids(
    package: PackageRef,
    identifiers: list[str],
    documents: dict[str, dict[str, object]],
    failed_ids: set[str],
) -> OsvLookup:
    advisories: list[OsvAdvisory] = []
    missed: list[str] = []
    for advisory_id in dict.fromkeys(identifiers):
        if advisory_id in failed_ids or advisory_id not in documents:
            missed.append(advisory_id)
            continue
        parsed = _parsed_advisory(documents[advisory_id], package, advisory_id)
        if parsed is None:
            missed.append(advisory_id)
            continue
        advisories.append(parsed)
    return OsvLookup(tuple(advisories), tuple(missed))


def _parsed_advisory(
    document: dict[str, object],
    package: PackageRef,
    advisory_id: str,
) -> OsvAdvisory | None:
    try:
        return _advisory_from_document(document, package, expected_id=advisory_id)
    except OsvError:
        logger.warning("osv_advisory_fetch_failed", advisory_id=advisory_id)
        return None


def _first_page(payload: dict[str, object]) -> dict[str, object]:
    results = payload.get("results")
    if not isinstance(results, list) or not results:
        raise OsvError("OSV querybatch response has no results")
    first = _as_dict(results[0])
    if first is None:
        raise OsvError("OSV querybatch result is not an object")
    return first


def _page_ids(page: dict[str, object]) -> list[str]:
    vulns = page.get("vulns")
    if vulns is None:
        return []
    if not isinstance(vulns, list):
        raise OsvError("OSV querybatch vulns field is not a list")
    identifiers: list[str] = []
    for item in vulns:
        entry = _as_dict(item)
        advisory_id = entry.get("id") if entry is not None else None
        if not isinstance(advisory_id, str) or _ADVISORY_ID.fullmatch(advisory_id) is None:
            raise OsvError("OSV querybatch listed an advisory id that cannot be fetched")
        identifiers.append(advisory_id)
    return identifiers


def _next_page_token(page: dict[str, object]) -> str | None:
    token = page.get("next_page_token")
    if not isinstance(token, str) or not token.strip():
        return None
    return token.strip()


def _json_object(response: httpx.Response, method: str, path: str) -> dict[str, object]:
    try:
        payload: object = response.json()
    except ValueError as error:
        raise OsvError(f"OSV {method} {path} returned invalid JSON") from error
    parsed = _as_dict(payload)
    if parsed is None:
        raise OsvError(f"OSV {method} {path} did not return a JSON object")
    return parsed


def _as_dict(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    parsed: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            return None
        parsed[key] = item
    return parsed


def _advisory_from_document(
    document: dict[str, object],
    package: PackageRef,
    *,
    expected_id: str,
) -> OsvAdvisory:
    advisory_id = document.get("id")
    if advisory_id != expected_id or not isinstance(advisory_id, str):
        raise OsvError(f"OSV advisory {expected_id} document does not match the requested id")
    return OsvAdvisory(
        id=advisory_id,
        aliases=_strings(document.get("aliases")),
        summary=_text(document.get("summary")),
        details=_text(document.get("details")),
        reference_urls=_reference_urls(document.get("references")),
        fixed_in=_fixed_versions(document.get("affected"), package),
        vectors=_vectors(document.get("severity")),
        ecosystem_severity=_ecosystem_severity(document),
        withdrawn=_withdrawn(document.get("withdrawn")),
    )


def _withdrawn(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    found: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            found.append(item.strip())
    return tuple(dict.fromkeys(found))


def _reference_urls(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    urls: list[str] = []
    for item in value:
        entry = _as_dict(item)
        url = entry.get("url") if entry is not None else None
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            urls.append(url)
    return tuple(dict.fromkeys(urls))


def _vectors(value: object) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        return ()
    vectors: list[tuple[str, str]] = []
    for item in value:
        entry = _as_dict(item)
        if entry is None:
            continue
        kind = entry.get("type")
        score = entry.get("score")
        if isinstance(kind, str) and isinstance(score, str) and score.strip():
            vectors.append((kind, score.strip()))
    return tuple(vectors)


def _ecosystem_severity(document: dict[str, object]) -> str | None:
    database = _as_dict(document.get("database_specific"))
    label = database.get("severity") if database is not None else None
    if isinstance(label, str) and label.strip():
        return label.strip()
    affected = document.get("affected")
    if not isinstance(affected, list):
        return None
    for item in affected:
        entry = _as_dict(item)
        specific = _as_dict(entry.get("ecosystem_specific")) if entry is not None else None
        nested = specific.get("severity") if specific is not None else None
        if isinstance(nested, str) and nested.strip():
            return nested.strip()
    return None


def _fixed_versions(affected: object, package: PackageRef) -> tuple[str, ...]:
    if not isinstance(affected, list):
        return ()
    wanted = _OSV_ECOSYSTEM[package.ecosystem].casefold()
    versions: list[str] = []
    for item in affected:
        entry = _as_dict(item)
        if entry is None or not _affects_package(entry, package.name, wanted):
            continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for span in ranges:
            events = _as_dict(span)
            if events is None or events.get("type") not in _PACKAGE_RANGES:
                continue
            raw_events = events.get("events")
            if not isinstance(raw_events, list):
                continue
            for event in raw_events:
                parsed = _as_dict(event)
                fixed = parsed.get("fixed") if parsed is not None else None
                if isinstance(fixed, str) and fixed.strip():
                    versions.append(fixed.strip())
    return tuple(dict.fromkeys(versions))


def _affects_package(entry: dict[str, object], name: str, ecosystem: str) -> bool:
    described = _as_dict(entry.get("package"))
    if described is None:
        return True
    raw_name = described.get("name")
    raw_ecosystem = described.get("ecosystem")
    if isinstance(raw_name, str) and raw_name.casefold() != name.casefold():
        return False
    return not isinstance(raw_ecosystem, str) or raw_ecosystem.casefold() == ecosystem
