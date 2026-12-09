from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from supply_shield.analyzers.heuristics import (
    CooldownAnalyzer,
    InstallScriptsAnalyzer,
    NewPackageAnalyzer,
)
from supply_shield.config import Settings
from supply_shield.core import (
    DecisionAction,
    Ecosystem,
    Finding,
    PackageRef,
    RequestContext,
    Severity,
)
from supply_shield.core.maintainer import Maintainer
from supply_shield.core.package_release import PackageRelease
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.policy import evaluate, load_policy

_REPO_POLICY = Path(__file__).resolve().parents[2] / "config" / "policy.yaml"

_SETTINGS = Settings(_env_file=None)
_CONTEXT = RequestContext(project="demo", build_id="build-1")


def _metadata(
    ecosystem: Ecosystem,
    name: str,
    version: str,
    published: datetime | None = None,
    **kwargs: object,
) -> UpstreamMetadata:
    # kwargs bridges untyped test convenience flags to typed models, so narrow
    # each one instead of ignoring the field types.
    raw_scripts = kwargs.get("scripts")
    raw_versions = kwargs.get("versions")
    scripts: dict[str, str] = raw_scripts if isinstance(raw_scripts, dict) else {}
    versions: list[PackageRelease] = (
        raw_versions
        if isinstance(raw_versions, list)
        else [PackageRelease(version=version, published_at=published)]
    )
    return UpstreamMetadata(
        package=PackageRef.of(ecosystem, name, version),
        versions=tuple(versions),
        scripts=scripts,
        maintainers=(Maintainer(name="Ada", email="ada@example.com"),),
    )


async def _run(
    analyzer: CooldownAnalyzer | InstallScriptsAnalyzer | NewPackageAnalyzer,
    package: PackageRef,
) -> list[Finding]:
    return await analyzer.analyze(package, _CONTEXT)


def _finding_rules(findings: list[Finding]) -> list[str]:
    return [f.rule for f in findings]


def _finding_severities(findings: list[Finding]) -> list[Severity]:
    return [f.severity for f in findings]


async def test_cooldown_flags_recently_published_version() -> None:
    published = datetime.now(UTC) - timedelta(days=1)
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", published)
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(CooldownAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["cooldown"]
    assert _finding_severities(findings) == [Severity.HIGH]


async def test_cooldown_allows_old_version() -> None:
    published = datetime.now(UTC) - timedelta(days=365)
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", published)
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(CooldownAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_cooldown_allows_version_without_date() -> None:
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", None)
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(CooldownAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_cooldown_allows_package_without_version() -> None:
    published = datetime.now(UTC) - timedelta(days=1)
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", published)
    package = PackageRef.of(Ecosystem.NPM, "lodash")
    findings = await _run(CooldownAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_cooldown_unknown_version_returns_nothing() -> None:
    published = datetime.now(UTC) - timedelta(days=1)
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", published)
    package = PackageRef.of(Ecosystem.NPM, "lodash", "9.9.9")
    findings = await _run(CooldownAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_flags_npm_preinstall() -> None:
    metadata = _metadata(
        Ecosystem.NPM,
        "lodash",
        "4.17.21",
        datetime.now(UTC),
        scripts={"preinstall": "node script.js"},
    )
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.CRITICAL]


async def test_install_scripts_flags_npm_postinstall() -> None:
    metadata = _metadata(
        Ecosystem.NPM,
        "lodash",
        "4.17.21",
        datetime.now(UTC),
        scripts={"postinstall": "node script.js"},
    )
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings != []


async def test_install_scripts_allows_npm_without_scripts() -> None:
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", datetime.now(UTC), scripts={})
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_evaluates_npm_per_version_when_latest_has_script() -> None:
    published = datetime.now(UTC)
    versions = [
        PackageRelease(version="1.0.0", published_at=published, scripts={}),
        PackageRelease(
            version="2.0.0",
            published_at=published,
            scripts={"install": "hasInstallScript"},
        ),
    ]
    metadata = _metadata(
        Ecosystem.NPM,
        "mixed-pkg",
        "2.0.0",
        published,
        versions=versions,
        scripts={"install": "hasInstallScript"},
    )
    analyzer = InstallScriptsAnalyzer(_SETTINGS, metadata)

    safe_findings = await _run(analyzer, PackageRef.of(Ecosystem.NPM, "mixed-pkg", "1.0.0"))
    risky_findings = await _run(analyzer, PackageRef.of(Ecosystem.NPM, "mixed-pkg", "2.0.0"))

    assert safe_findings == []
    assert _finding_rules(risky_findings) == ["install_scripts"]


async def test_install_scripts_flags_pypi_install_logic() -> None:
    metadata = _metadata(
        Ecosystem.PYPI,
        "requests",
        "2.19.0",
        datetime.now(UTC),
        scripts={"setup": "python setup.py install"},
    )
    package = PackageRef.of(Ecosystem.PYPI, "requests", "2.19.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings != []


async def test_install_scripts_allows_pypi_without_scripts() -> None:
    metadata = _metadata(Ecosystem.PYPI, "requests", "2.19.0", datetime.now(UTC), scripts={})
    package = PackageRef.of(Ecosystem.PYPI, "requests", "2.19.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_flags_pypi_sdist_only_release() -> None:
    metadata = _metadata(
        Ecosystem.PYPI,
        "requests",
        "1.0",
        datetime.now(UTC),
        versions=[PackageRelease(version="1.0", sdist_only=True)],
    )
    package = PackageRef.of(Ecosystem.PYPI, "requests", "1.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.MEDIUM]
    assert findings[0].detail == "PyPI release offers only an sdist"


async def test_install_scripts_flags_pypi_sdist_only_release_version_equivalence() -> None:
    metadata = _metadata(
        Ecosystem.PYPI,
        "requests",
        "1.0",
        datetime.now(UTC),
        versions=[PackageRelease(version="1.0", sdist_only=True)],
    )
    package = PackageRef.of(Ecosystem.PYPI, "requests", "1.0.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.MEDIUM]
    assert findings[0].detail == "PyPI release offers only an sdist"


async def test_install_scripts_allows_pypi_wheel_and_sdist_release() -> None:
    metadata = _metadata(
        Ecosystem.PYPI,
        "requests",
        "2.0",
        datetime.now(UTC),
        versions=[PackageRelease(version="2.0")],
    )
    package = PackageRef.of(Ecosystem.PYPI, "requests", "2.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_exact_match_before_pep440_equivalence() -> None:
    """1.0 sdist-only + 1.0.0 wheel: pedir 1.0.0 no debe ser falso positivo."""
    published = datetime.now(UTC)
    versions = [
        PackageRelease(version="1.0", published_at=published, sdist_only=True),
        PackageRelease(version="1.0.0", published_at=published, sdist_only=False),
    ]
    metadata = _metadata(
        Ecosystem.PYPI,
        "demo-pkg",
        "1.0.0",
        published,
        versions=versions,
    )
    package = PackageRef.of(Ecosystem.PYPI, "demo-pkg", "1.0.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_npm_exact_match_before_pep440() -> None:
    """Versiones npm prerelease equivalentes por PEP 440: exact match gana."""
    published = datetime.now(UTC)
    versions = [
        PackageRelease(version="1.0.0-alpha", published_at=published, scripts={}),
        PackageRelease(
            version="1.0.0a1",
            published_at=published,
            scripts={"postinstall": "node script.js"},
        ),
    ]
    metadata = _metadata(
        Ecosystem.NPM,
        "demo-pkg",
        "1.0.0-alpha",
        published,
        versions=versions,
    )
    package = PackageRef.of(Ecosystem.NPM, "demo-pkg", "1.0.0-alpha")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_install_scripts_release_without_scripts_falls_back_to_package_level() -> None:
    """Un release sin scripts (None) cae al fallback metadata.scripts del paquete."""
    published = datetime.now(UTC)
    versions = [
        PackageRelease(version="1.0.0", published_at=published),
    ]
    metadata = _metadata(
        Ecosystem.NPM,
        "demo-pkg",
        "1.0.0",
        published,
        versions=versions,
        scripts={"install": "node script.js"},
    )
    package = PackageRef.of(Ecosystem.NPM, "demo-pkg", "1.0.0")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.CRITICAL]


async def test_install_scripts_allows_pypi_unknown_version() -> None:
    metadata = _metadata(
        Ecosystem.PYPI,
        "requests",
        "1.0",
        datetime.now(UTC),
        versions=[PackageRelease(version="1.0", sdist_only=True)],
    )
    package = PackageRef.of(Ecosystem.PYPI, "requests", "9.9.9")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_policy_does_not_block_pypi_sdist_only_finding() -> None:
    policy = load_policy(_REPO_POLICY)
    finding = Finding(
        rule="install_scripts",
        severity=Severity.MEDIUM,
        source="heuristics",
        detail="PyPI release offers only an sdist",
        package=PackageRef.of(Ecosystem.PYPI, "requests", "1.0"),
    )
    decision = evaluate([finding], _CONTEXT, policy)

    assert decision.action is DecisionAction.WARN


async def test_new_package_flags_young_package_with_few_versions() -> None:
    published = datetime.now(UTC) - timedelta(days=5)
    versions = [
        PackageRelease(version="0.1.0", published_at=published),
        PackageRelease(version="0.2.0", published_at=published),
    ]
    metadata = _metadata(Ecosystem.NPM, "new-pkg", "0.2.0", published, versions=versions)
    package = PackageRef.of(Ecosystem.NPM, "new-pkg", "0.2.0")
    findings = await _run(NewPackageAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["new_package"]
    assert _finding_severities(findings) == [Severity.MEDIUM]


async def test_new_package_allows_old_package() -> None:
    published = datetime.now(UTC) - timedelta(days=365)
    versions = [
        PackageRelease(version="1.0.0", published_at=published),
    ]
    metadata = _metadata(Ecosystem.NPM, "old-pkg", "1.0.0", published, versions=versions)
    package = PackageRef.of(Ecosystem.NPM, "old-pkg", "1.0.0")
    findings = await _run(NewPackageAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_new_package_allows_package_with_many_versions() -> None:
    published = datetime.now(UTC) - timedelta(days=5)
    versions = [PackageRelease(version=f"{i}.0.0", published_at=published) for i in range(10)]
    metadata = _metadata(Ecosystem.NPM, "many-versions", "9.0.0", published, versions=versions)
    package = PackageRef.of(Ecosystem.NPM, "many-versions", "9.0.0")
    findings = await _run(NewPackageAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


async def test_new_package_allows_package_without_dates() -> None:
    versions = [PackageRelease(version="0.1.0", published_at=None)]
    metadata = _metadata(Ecosystem.NPM, "nodate-pkg", "0.1.0", None, versions=versions)
    package = PackageRef.of(Ecosystem.NPM, "nodate-pkg", "0.1.0")
    findings = await _run(NewPackageAnalyzer(_SETTINGS, metadata), package)

    assert findings == []


@pytest.mark.parametrize("days", [2, 30, 31])
async def test_cooldown_threshold_is_configurable(days: int) -> None:
    published = datetime.now(UTC) - timedelta(days=days)
    metadata = _metadata(Ecosystem.NPM, "lodash", "4.17.21", published)
    package = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")
    settings = Settings(_env_file=None, heuristics_cooldown_days=days - 1)
    findings = await _run(CooldownAnalyzer(settings, metadata), package)

    assert findings == []


async def test_install_scripts_npm_exact_version_wins_over_earlier_equivalent_release() -> None:
    published = datetime.now(UTC)
    versions = [
        PackageRelease(version="1.0.0-b.1", published_at=published, scripts={}),
        PackageRelease(
            version="1.0.0-beta.1",
            published_at=published,
            scripts={"postinstall": "node x"},
        ),
    ]
    metadata = _metadata(
        Ecosystem.NPM,
        "evil",
        "1.0.0-beta.1",
        published,
        versions=versions,
    )
    package = PackageRef.of(Ecosystem.NPM, "evil", "1.0.0-beta.1")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.CRITICAL]


async def test_install_scripts_pypi_equivalence_ignores_case() -> None:
    published = datetime.now(UTC)
    versions = [
        PackageRelease(
            version="1.0.0-RC.1",
            published_at=published,
            sdist_only=True,
        ),
    ]
    metadata = _metadata(
        Ecosystem.PYPI,
        "lib",
        "1.0.0-rc.1",
        published,
        versions=versions,
    )
    package = PackageRef.of(Ecosystem.PYPI, "lib", "1.0.0-rc.1")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert _finding_rules(findings) == ["install_scripts"]
    assert _finding_severities(findings) == [Severity.MEDIUM]


async def test_install_scripts_npm_case_variant_is_not_equivalent() -> None:
    published = datetime.now(UTC)
    versions = [
        PackageRelease(
            version="1.0.0-RC.1",
            published_at=published,
            scripts={"postinstall": "node x"},
        ),
    ]
    metadata = _metadata(
        Ecosystem.NPM,
        "evil",
        "1.0.0-rc.1",
        published,
        versions=versions,
    )
    package = PackageRef.of(Ecosystem.NPM, "evil", "1.0.0-rc.1")
    findings = await _run(InstallScriptsAnalyzer(_SETTINGS, metadata), package)

    assert findings == []
