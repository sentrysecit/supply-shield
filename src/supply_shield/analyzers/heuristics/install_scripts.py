from __future__ import annotations

from packaging.version import InvalidVersion, Version

from supply_shield.config import Settings
from supply_shield.core import Ecosystem, Finding, PackageRef, RequestContext, Severity
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.policy.rules import Rule

_RISKY_SCRIPTS = {"preinstall", "install", "postinstall"}


def _scripts_for(metadata: UpstreamMetadata, version: str | None) -> dict[str, str]:
    if version is None:
        return metadata.scripts
    for release in metadata.versions:
        if release.version == version:
            return release.scripts if release.scripts is not None else metadata.scripts
    if metadata.package.ecosystem == Ecosystem.PYPI:
        try:
            target = Version(version)
        except InvalidVersion:
            return metadata.scripts
        for release in metadata.versions:
            try:
                if Version(release.version) == target:
                    return release.scripts if release.scripts is not None else metadata.scripts
            except InvalidVersion:
                continue
    return metadata.scripts


class InstallScriptsAnalyzer:
    rule = Rule.INSTALL_SCRIPTS.value

    def __init__(self, settings: Settings, metadata: UpstreamMetadata) -> None:
        self.settings = settings
        self.metadata = metadata

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        scripts = _scripts_for(self.metadata, package.version)
        ecosystem = self.metadata.package.ecosystem
        if ecosystem == Ecosystem.NPM:
            declared = set(scripts.keys()) & _RISKY_SCRIPTS
            if declared:
                return [
                    Finding(
                        rule="install_scripts",
                        severity=Severity.CRITICAL,
                        source="heuristics",
                        detail=(
                            f"npm package declares install scripts: {', '.join(sorted(declared))}"
                        ),
                        package=package,
                    )
                ]
        elif ecosystem == Ecosystem.PYPI:
            if "sdist-only" in scripts:
                return [
                    Finding(
                        rule="install_scripts",
                        severity=Severity.MEDIUM,
                        source="heuristics",
                        detail="PyPI release offers only an sdist",
                        package=package,
                    )
                ]
            if scripts:
                return [
                    Finding(
                        rule="install_scripts",
                        severity=Severity.CRITICAL,
                        source="heuristics",
                        detail="PyPI package declares install logic",
                        package=package,
                    )
                ]
        return []
