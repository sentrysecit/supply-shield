"""Unit tests for observed build artifact recording and CycloneDX SBOM generation (D2-4)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import validate  # type: ignore[import-untyped]

from supply_shield.core import Ecosystem, Finding, PackageRef, RequestContext, Severity
from supply_shield.core.enums import DecisionAction
from supply_shield.core.policy_decision import PolicyDecision
from supply_shield.sbom.observed import (
    InMemoryObservedBuildStore,
    ObservedArtifact,
    build_observed_sbom,
    make_verified_recorder,
    observed_store_from,
)

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "cyclonedx-bom-1.6.schema.json"


async def test_store_records_deduplicates_and_sorts_by_purl() -> None:
    store = InMemoryObservedBuildStore(max_builds=8)
    pkg_b = PackageRef.of(Ecosystem.NPM, "zod", "3.23.0")
    pkg_a = PackageRef.of(Ecosystem.NPM, "axios", "1.7.0")
    finding = Finding(
        rule="install_scripts",
        severity=Severity.HIGH,
        source="heuristics",
        detail="declares postinstall",
        package=pkg_a,
    )

    await store.record("frontend", "build-1", ObservedArtifact(package=pkg_b, digest="sha512:bb"))
    await store.record("frontend", "build-1", ObservedArtifact(package=pkg_a, digest="sha512:aa"))
    # Duplicate download of axios adds finding without duplicating component.
    await store.record(
        "frontend",
        "build-1",
        ObservedArtifact(package=pkg_a, digest="sha512:aa", findings=(finding,)),
    )

    artifacts = await store.get_artifacts("frontend", "build-1")
    assert [a.package.purl for a in artifacts] == [pkg_a.purl, pkg_b.purl]
    assert artifacts[0].digest == "sha512:aa"
    assert artifacts[0].findings == (finding,)


async def test_store_isolates_projects_and_builds() -> None:
    store = InMemoryObservedBuildStore()
    pkg = PackageRef.of(Ecosystem.PYPI, "requests", "2.32.3")

    await store.record("backend", "b-1", ObservedArtifact(package=pkg, digest="sha256:aa"))

    assert len(await store.get_artifacts("backend", "b-1")) == 1
    assert await store.get_artifacts("frontend", "b-1") == ()
    assert await store.get_artifacts("backend", "b-2") == ()


async def test_store_evicts_least_recently_used_build() -> None:
    store = InMemoryObservedBuildStore(max_builds=2)
    pkg = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")

    await store.record("app", "b-1", ObservedArtifact(package=pkg))
    await store.record("app", "b-2", ObservedArtifact(package=pkg))
    # Touch b-1 so b-2 becomes least recently used.
    assert len(await store.get_artifacts("app", "b-1")) == 1

    await store.record("app", "b-3", ObservedArtifact(package=pkg))

    assert len(await store.get_artifacts("app", "b-1")) == 1
    assert await store.get_artifacts("app", "b-2") == ()
    assert len(await store.get_artifacts("app", "b-3")) == 1


def test_store_rejects_non_positive_capacity() -> None:
    with pytest.raises(ValueError, match="max_builds"):
        InMemoryObservedBuildStore(max_builds=0)


async def test_store_ignores_blank_or_overlong_build_ids() -> None:
    store = InMemoryObservedBuildStore()
    pkg = PackageRef.of(Ecosystem.NPM, "ms", "2.1.3")

    await store.record("app", "   ", ObservedArtifact(package=pkg))
    await store.record("app", "x" * 256, ObservedArtifact(package=pkg))

    assert await store.get_artifacts("app", "   ") == ()
    assert await store.get_artifacts("app", "x" * 256) == ()


def test_build_observed_sbom_validates_against_cyclonedx_1_6_schema() -> None:
    npm_pkg = PackageRef.of(Ecosystem.NPM, "express", "4.18.2")
    pypi_pkg = PackageRef.of(Ecosystem.PYPI, "httpx", "0.28.1")
    advisory = Finding(
        rule="vulnerability",
        severity=Severity.MEDIUM,
        source="osv",
        detail="Moderate issue",
        package=npm_pkg,
        advisory_ids=("GHSA-1234-5678-90ab",),
    )
    artifacts = (
        ObservedArtifact(package=pypi_pkg, digest=f"sha256:{'a' * 64}"),
        ObservedArtifact(package=npm_pkg, digest=f"sha512:{'b' * 128}", findings=(advisory,)),
    )

    raw = build_observed_sbom("demo-project", "ci-42", artifacts)
    document = json.loads(raw)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validate(instance=document, schema=schema)

    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.6"
    assert document["metadata"]["component"]["name"] == "demo-project"
    assert document["metadata"]["component"]["version"] == "ci-42"

    libraries = [c for c in document["components"] if c["type"] == "library"]
    by_purl = {c["purl"]: c for c in libraries}
    assert set(by_purl) == {npm_pkg.purl, pypi_pkg.purl}
    assert by_purl[npm_pkg.purl]["hashes"] == [{"alg": "SHA-512", "content": "b" * 128}]
    assert by_purl[pypi_pkg.purl]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
    assert len(document["vulnerabilities"]) == 1
    assert document["vulnerabilities"][0]["id"] == "GHSA-1234-5678-90ab"


async def test_make_verified_recorder_returns_none_without_build_id_or_store() -> None:
    pkg = PackageRef.of(Ecosystem.NPM, "express", "4.18.2")
    app_with_store = SimpleNamespace(
        state=SimpleNamespace(observed_builds=InMemoryObservedBuildStore())
    )
    app_without_store = SimpleNamespace(state=SimpleNamespace())

    assert observed_store_from(app_without_store) is None
    assert (
        make_verified_recorder(
            app_with_store, RequestContext(project="p", build_id=None), pkg, None
        )
        is None
    )
    assert (
        make_verified_recorder(
            app_with_store, RequestContext(project="p", build_id="x" * 256), pkg, None
        )
        is None
    )
    assert (
        make_verified_recorder(
            app_without_store, RequestContext(project="p", build_id="b-1"), pkg, None
        )
        is None
    )


async def test_make_verified_recorder_swallows_store_errors() -> None:
    class BrokenStore:
        async def record(self, project: str, build_id: str, artifact: ObservedArtifact) -> None:
            raise RuntimeError("boom")

        async def get_artifacts(self, project: str, build_id: str) -> tuple[ObservedArtifact, ...]:
            return ()

    pkg = PackageRef.of(Ecosystem.NPM, "express", "4.18.2")
    app = SimpleNamespace(state=SimpleNamespace(observed_builds=BrokenStore()))
    decision = PolicyDecision(action=DecisionAction.ALLOW)
    recorder = make_verified_recorder(
        app, RequestContext(project="p", build_id="b-1"), pkg, decision
    )
    assert recorder is not None
    # Must not raise even if the store fails.
    await recorder(f"sha512:{'c' * 128}")
