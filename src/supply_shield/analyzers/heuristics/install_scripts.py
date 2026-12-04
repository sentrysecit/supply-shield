from __future__ import annotations

from supply_shield.config import Settings
from supply_shield.core import Ecosystem, Finding, PackageRef, RequestContext, Severity
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.policy.rules import Rule

_RISKY_SCRIPTS = {"preinstall", "install", "postinstall"}


class InstallScriptsAnalyzer:
    rule = Rule.INSTALL_SCRIPTS.value

    def __init__(self, settings: Settings, metadata: UpstreamMetadata) -> None:
        self.settings = settings
        self.metadata = metadata

    def _npm_scripts_for(self, package: PackageRef) -> dict[str, str]:
        """Devuelve los scripts de la versión pedida o, si no hay por versión, los del paquete."""
        if package.version is not None:
            for release in self.metadata.versions:
                if release.version == package.version:
                    if release.scripts is not None:
                        return release.scripts
                    break
        return self.metadata.scripts

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        ecosystem = self.metadata.package.ecosystem
        if ecosystem == Ecosystem.NPM:
            declared = set(self._npm_scripts_for(package).keys()) & _RISKY_SCRIPTS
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
            if self.metadata.scripts:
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
