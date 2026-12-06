"""Identidad de configuración de los analizadores: estable, completa y sin excepciones."""

from pathlib import Path

import pytest

from supply_shield.config import Settings
from supply_shield.main import _analyzer_identity, _dir_digest, _file_digest


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"_env_file": None}
    values.update(overrides)
    return Settings.model_validate(values)


def test_identity_is_deterministic_for_equal_settings() -> None:
    assert _analyzer_identity(_settings()) == _analyzer_identity(_settings())


def test_identity_is_a_short_hex_digest() -> None:
    identity = _analyzer_identity(_settings())

    assert len(identity) == 16
    assert all(character in "0123456789abcdef" for character in identity)


def test_a_shifted_heuristic_day_changes_the_identity() -> None:
    lax = _analyzer_identity(_settings(heuristics_cooldown_days=1))
    strict = _analyzer_identity(_settings(heuristics_cooldown_days=30))

    assert lax != strict


@pytest.mark.parametrize(
    "overrides",
    [
        {"heuristics_new_package_days": 30},
        {"heuristics_new_package_max_versions": 2},
        {"typosquatting_high_threshold": 0.80},
        {"typosquatting_report_threshold": 0.55},
    ],
    ids=["new-package-days", "max-versions", "high-threshold", "report-threshold"],
)
def test_every_analyzer_setting_moves_the_identity(overrides: dict[str, object]) -> None:
    plain = _analyzer_identity(_settings())

    assert _analyzer_identity(_settings(**overrides)) != plain


def test_a_new_name_in_the_popular_list_changes_the_identity(tmp_path: Path) -> None:
    popular = tmp_path / "popular"
    popular.mkdir()
    (popular / "npm.json").write_text('{"packages": ["semver"]}', encoding="utf-8")
    settings = _settings(
        popular_packages_dir=popular,
        typosquatting_allowlist_file=tmp_path / "absent-allowlist.yaml",
        projects_file=tmp_path / "absent-projects.yaml",
    )
    before = _analyzer_identity(settings)

    (popular / "npm.json").write_text('{"packages": ["semver", "smver"]}', encoding="utf-8")

    assert _analyzer_identity(settings) != before


def test_a_byte_of_the_allowlist_changes_the_identity(tmp_path: Path) -> None:
    allowlist = tmp_path / "allowlist.yaml"
    allowlist.write_text("npm: []\n", encoding="utf-8")
    settings = _settings(
        projects_file=tmp_path / "absent-projects.yaml",
        popular_packages_dir=tmp_path / "absent-popular",
        typosquatting_allowlist_file=allowlist,
    )
    before = _analyzer_identity(settings)

    allowlist.write_text("npm: [semver]\n", encoding="utf-8")

    assert _analyzer_identity(settings) != before


def test_a_byte_of_the_projects_file_changes_the_identity(tmp_path: Path) -> None:
    projects = tmp_path / "projects.yaml"
    projects.write_text("projects:\n  - name: demo\n    token_hash: x\n", encoding="utf-8")
    settings = _settings(
        projects_file=projects,
        popular_packages_dir=tmp_path / "absent-popular",
        typosquatting_allowlist_file=tmp_path / "absent-allowlist.yaml",
    )
    before = _analyzer_identity(settings)

    projects.write_text(
        "projects:\n  - name: demo\n    internal_names: [smver]\n    token_hash: x\n",
        encoding="utf-8",
    )

    assert _analyzer_identity(settings) != before


def test_missing_files_are_reported_not_raised(tmp_path: Path) -> None:
    assert _file_digest(tmp_path / "absent.yaml") == "missing"
    assert _dir_digest(tmp_path / "absent-dir") == "missing"


def test_the_identity_tolerates_missing_files(tmp_path: Path) -> None:
    settings = _settings(
        projects_file=tmp_path / "absent-projects.yaml",
        popular_packages_dir=tmp_path / "absent-popular",
        typosquatting_allowlist_file=tmp_path / "absent-allowlist.yaml",
    )

    assert _analyzer_identity(settings) == _analyzer_identity(settings)


def test_the_dir_digest_ignores_subdirectory_names_but_not_their_bytes(tmp_path: Path) -> None:
    root = tmp_path / "data"
    (root / "nested").mkdir(parents=True)
    (root / "nested" / "pypi.json").write_text('{"packages": ["requests"]}', encoding="utf-8")
    before = _dir_digest(root)

    (root / "nested" / "pypi.json").write_text('{"packages": ["requests2"]}', encoding="utf-8")

    assert _dir_digest(root) != before
