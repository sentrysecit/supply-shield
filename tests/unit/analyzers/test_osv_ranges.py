"""Rangos de OSV aplicados en memoria, sin consultar la red."""

import json
from pathlib import Path

from supply_shield.analyzers.vulnerabilities.ranges import affects_version

_FIXTURES = Path(__file__).parent / "fixtures" / "osv"


def _document(name: str) -> dict[str, object]:
    raw: object = json.loads((_FIXTURES / name).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        msg = f"{name} is not a JSON object"
        raise TypeError(msg)
    parsed: dict[str, object] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            msg = f"{name} has a non-string key"
            raise TypeError(msg)
        parsed[key] = value
    return parsed


def test_lodash_advisory_stops_at_the_fixed_release() -> None:
    document = _document("GHSA-35jh-r3h4-6jhm.json")
    assert affects_version(document, name="lodash", ecosystem="npm", version="4.17.20") is True
    assert affects_version(document, name="lodash", ecosystem="npm", version="4.17.21") is False
    assert affects_version(document, name="lodash", ecosystem="npm", version="4.18.2") is False


def test_malware_introduced_at_zero_covers_later_releases() -> None:
    document = _document("MAL-2025-20690.json")
    assert (
        affects_version(document, name="flatmap-stream", ecosystem="npm", version="0.1.1") is True
    )
    assert (
        affects_version(document, name="flatmap-stream", ecosystem="npm", version="9.0.0") is True
    )


def test_last_affected_includes_that_version_only() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "left-pad", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"last_affected": "1.2.3"}],
                    }
                ],
            }
        ]
    }
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.2.3") is True
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.2.4") is False


def test_limit_drops_versions_at_or_after_it() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "left-pad", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}, {"limit": "3.0.0"}],
                    }
                ],
            }
        ]
    }
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.0.0") is True
    assert affects_version(document, name="left-pad", ecosystem="npm", version="3.0.0") is False


def test_enumerated_version_matches_an_equal_text() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "requests", "ecosystem": "PyPI"},
                "versions": ["2.19.0"],
            }
        ]
    }
    assert affects_version(document, name="requests", ecosystem="PyPI", version="2.19.0") is True
    assert affects_version(document, name="requests", ecosystem="PyPI", version="2.19") is True
    assert affects_version(document, name="requests", ecosystem="PyPI", version="2.20.0") is False


def test_local_variant_matches_an_enumerated_public_version() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "demo", "ecosystem": "PyPI"},
                "versions": ["1.0"],
            }
        ]
    }

    assert affects_version(document, name="demo", ecosystem="PyPI", version="1.0+local") is True
    assert affects_version(document, name="demo", ecosystem="PyPI", version="1.1+local") is False


def test_local_range_bound_keeps_the_exact_local_comparison() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "demo", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0+local"}],
                    }
                ],
            }
        ]
    }

    assert affects_version(document, name="demo", ecosystem="PyPI", version="1.0+local") is True
    assert affects_version(document, name="demo", ecosystem="PyPI", version="0.9+local") is False


def test_another_package_in_the_same_advisory_does_not_match() -> None:
    document = _document("GHSA-35jh-r3h4-6jhm.json")
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.0.0") is False


def test_git_range_does_not_cover_a_release_version() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "left-pad", "ecosystem": "npm"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]}],
            }
        ]
    }
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.0.0") is False


def test_unknown_range_type_is_inconclusive() -> None:
    document = {
        "affected": [
            {
                "package": {"name": "left-pad", "ecosystem": "npm"},
                "ranges": [{"type": "UNKNOWN", "events": [{"introduced": "0"}]}],
            }
        ]
    }
    assert affects_version(document, name="left-pad", ecosystem="npm", version="1.0.0") is None
