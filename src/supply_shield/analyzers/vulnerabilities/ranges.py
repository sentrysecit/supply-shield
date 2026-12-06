"""Decide si un aviso de OSV afecta a una versión, sin volver a preguntar.

OSV, consultado por nombre, devuelve todos los avisos del paquete. El proxy
aplica aquí los rangos para no pedir una vez por cada versión publicada.
``None`` significa que el rango no se puede leer: quien llama tiene que
confirmar esa versión con OSV.
"""

from collections.abc import Mapping

from packaging.version import InvalidVersion, Version

_RANGE_TYPES = frozenset({"SEMVER", "ECOSYSTEM"})
_OPEN_START = frozenset({"0", "*"})


def affects_version(
    document: Mapping[str, object],
    *,
    name: str,
    ecosystem: str,
    version: str,
) -> bool | None:
    """``True`` si algún rango del aviso cubre ``version``.

    ``False`` si el aviso habla de este paquete y ninguna entrada lo cubre, o
    si no lo menciona. ``None`` si falta el campo o un rango no se puede
    comparar: no es lo mismo que "no afecta".
    """
    affected = document.get("affected")
    if not isinstance(affected, list) or not affected:
        return None
    saw_package = False
    inconclusive = False
    wanted = ecosystem.casefold()
    for item in affected:
        entry = _as_dict(item)
        if entry is None or not _same_package(entry, name, wanted):
            continue
        saw_package = True
        status = _entry_matches(entry, version)
        if status is True:
            return True
        if status is None:
            inconclusive = True
    if not saw_package:
        return False
    if inconclusive:
        return None
    return False


def _entry_matches(entry: dict[str, object], version: str) -> bool | None:
    listed = entry.get("versions")
    ranges = entry.get("ranges")
    has_list = isinstance(listed, list) and any(
        isinstance(item, str) and item.strip() for item in listed
    )
    has_ranges = isinstance(ranges, list) and len(ranges) > 0
    if not has_list and not has_ranges:
        return True
    if has_list and isinstance(listed, list) and _listed(listed, version):
        return True
    if not has_ranges:
        return False
    return _ranges_match(ranges, version)


def _ranges_match(ranges: object, version: str) -> bool | None:
    if not isinstance(ranges, list):
        return None
    inconclusive = False
    for span in ranges:
        item = _as_dict(span)
        if item is None:
            inconclusive = True
            continue
        kind = item.get("type")
        if kind == "GIT":
            continue
        if kind not in _RANGE_TYPES:
            inconclusive = True
            continue
        status = _events_match(item.get("events"), version)
        if status is True:
            return True
        if status is None:
            inconclusive = True
    if inconclusive:
        return None
    return False


def _events_match(events: object, version: str) -> bool | None:
    """Recorre los eventos en el orden de OSV. ``limit`` deja el rango fuera."""
    parsed = _event_dicts(events)
    if parsed is None:
        return None
    if not parsed:
        return False
    limited = _outside_limit(parsed, version)
    if limited is None:
        return None
    if limited:
        return False
    return _apply_events(parsed, version)


def _event_dicts(events: object) -> list[dict[str, object]] | None:
    if not isinstance(events, list):
        return None
    parsed: list[dict[str, object]] = []
    for event in events:
        item = _as_dict(event)
        if item is None:
            return None
        parsed.append(item)
    return parsed


def _outside_limit(events: list[dict[str, object]], version: str) -> bool | None:
    for item in events:
        limit = item.get("limit")
        if not isinstance(limit, str) or not limit.strip():
            continue
        order = _order(version, limit.strip())
        if order is None:
            return None
        if order >= 0:
            return True
    return False


def _apply_events(events: list[dict[str, object]], version: str) -> bool | None:
    affected = False
    for item in events:
        step = _apply_event(item, version, affected)
        if step is None:
            return None
        affected = step
    return affected


def _apply_event(item: dict[str, object], version: str, affected: bool) -> bool | None:
    introduced = _bound(item.get("introduced"))
    fixed = _bound(item.get("fixed"))
    last_affected = _bound(item.get("last_affected"))
    if introduced is not None:
        if introduced in _OPEN_START:
            affected = True
        else:
            order = _order(version, introduced)
            if order is None:
                return None
            if order >= 0:
                affected = True
    if fixed is not None:
        order = _order(version, fixed)
        if order is None:
            return None
        if order >= 0:
            affected = False
    if last_affected is not None:
        order = _order(version, last_affected)
        if order is None:
            return None
        if order > 0:
            affected = False
    return affected


def _bound(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _listed(versions: list[object], version: str) -> bool:
    wanted = version.strip()
    parsed = _parse(wanted)
    public = Version(parsed.public) if parsed is not None and parsed.local is not None else parsed
    for item in versions:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if text == wanted:
            return True
        if parsed is None:
            continue
        other = _parse(text)
        if other is not None and other in (parsed, public):
            return True
    return False


def _same_package(entry: dict[str, object], name: str, ecosystem: str) -> bool:
    described = _as_dict(entry.get("package"))
    if described is None:
        return True
    raw_name = described.get("name")
    raw_ecosystem = described.get("ecosystem")
    if isinstance(raw_name, str) and raw_name.casefold() != name.casefold():
        return False
    return not isinstance(raw_ecosystem, str) or raw_ecosystem.casefold() == ecosystem


def _order(left: str, right: str) -> int | None:
    parsed_left = _parse(left)
    parsed_right = _parse(right)
    if parsed_left is None or parsed_right is None:
        return None
    if parsed_left.local is not None and parsed_right.local is None:
        parsed_left = Version(parsed_left.public)
    if parsed_left < parsed_right:
        return -1
    if parsed_left > parsed_right:
        return 1
    return 0


def _parse(value: str) -> Version | None:
    text = value.strip()
    if len(text) > 1 and text[0] in {"v", "V"} and text[1].isdigit():
        text = text[1:]
    try:
        return Version(text)
    except InvalidVersion:
        return None


def _as_dict(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    parsed: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            return None
        parsed[key] = item
    return parsed
