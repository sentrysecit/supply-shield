"""Pruebas de ``proxy/validation.py``: nombres, rutas de artefacto y filenames (D1-4).

Escenarios S01-S06, S09-S11, S13, S56, S57, S61, S62, S64, S77 y S101 de
``docs/stories/test-plan-D1-4.md``. Los caracteres especiales se construyen con
``chr`` para que el archivo fuente quede en ASCII imprimible.
"""

import time

import pytest

from supply_shield.core.enums import Ecosystem
from supply_shield.proxy.validation import (
    validate_artifact_path,
    validate_package_name,
    validate_tarball_filename,
)

_NUL = chr(0)
_LF = chr(10)
_CRLF = chr(13) + chr(10)
_BACKSLASH = chr(92)
_CYRILLIC_A = chr(0x0430)
_FULLWIDTH_L = chr(0xFF4C)
_ARABIC_THREE = chr(0x0663)
_ZERO_WIDTH_SPACE = chr(0x200B)

# --- S01, S02, S61, S101: nombres válidos ----------------------------------------


@pytest.mark.parametrize(
    "name",
    ["lodash", "@types/node", "a", "left-pad", "~tilde", "JSONStream", "socket.io", "x" * 214],
)
def test_npm_accepts_valid_names_unchanged(name: str) -> None:
    assert validate_package_name(Ecosystem.NPM, name) == name


@pytest.mark.parametrize(
    ("name", "canonical"),
    [
        ("requests", "requests"),
        ("Django", "django"),
        ("zope.interface", "zope-interface"),
        ("typing_extensions", "typing-extensions"),
        ("Flask-Cors", "flask-cors"),
        ("ruamel.yaml.clib", "ruamel-yaml-clib"),
        ("backports.zoneinfo", "backports-zoneinfo"),
        ("DJA__NGO", "dja-ngo"),
        ("dja.-_ngo", "dja-ngo"),
    ],
)
def test_pypi_accepts_and_normalizes_valid_names(name: str, canonical: str) -> None:
    assert validate_package_name(Ecosystem.PYPI, name) == canonical


# --- S03, S04, S06, S56, S57, S64: nombres npm maliciosos ----------------------


@pytest.mark.parametrize(
    "name",
    [
        "..",
        "../etc",
        "foo/bar",
        "@scope/",
        f"foo{_NUL}",
        "foo bar",
        "foo?x=1",
        "foo#x",
        "foo%2fbar",
        ".hidden",
        "_private",
        f"lod{_CYRILLIC_A}sh",
        f"{_FULLWIDTH_L}odash",
        "x" * 215,
        "",
        f"lodash{_LF}",
        f"lodash{_CRLF}X-Injected: 1",
        f"lodash{_ARABIC_THREE}",
    ],
)
def test_npm_rejects_malformed_names(name: str) -> None:
    with pytest.raises(ValueError, match="invalid npm package name"):
        validate_package_name(Ecosystem.NPM, name)


# --- S05, S06, S56, S57, S64: nombres PyPI maliciosos ---------------------------


@pytest.mark.parametrize(
    "name",
    [
        "-requests",
        "requests-",
        "req/uests",
        "..",
        "requests%2f..",
        "",
        f"requests{_ZERO_WIDTH_SPACE}",
        "r" + chr(0xE9) + "qu",
        f"requests{_LF}",
        f"requests{_CRLF}X-Injected: 1",
        f"requests{_ARABIC_THREE}",
        "requests" + chr(0xFF11),
    ],
)
def test_pypi_rejects_malformed_names(name: str) -> None:
    with pytest.raises(ValueError, match="invalid pypi package name"):
        validate_package_name(Ecosystem.PYPI, name)


# --- S77: entradas gigantes se rechazan sin coste --------------------------------


@pytest.mark.parametrize("ecosystem", list(Ecosystem))
def test_huge_names_are_rejected_quickly(ecosystem: Ecosystem) -> None:
    started = time.perf_counter()
    for name in ("a" * 1_000_000, "a-" * 500_000 + "!", "a." * 500_000 + "-"):
        with pytest.raises(ValueError, match="invalid"):
            validate_package_name(ecosystem, name)
    assert time.perf_counter() - started < 0.5


def test_huge_artifact_path_is_rejected_quickly() -> None:
    started = time.perf_counter()
    with pytest.raises(ValueError, match="invalid artifact path"):
        validate_artifact_path("ab/" + "a" * 100_000 + ".whl")
    assert time.perf_counter() - started < 0.5


# --- S09-S11, S101: rutas de artefacto --------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "ab/cd/requests-2.32.0-py3-none-any.whl",
        "ab/cd/0123456789abcdef/zope.interface-6.0.tar.gz",
        "ab/cd/Django-5.0-py3-none-any.whl.metadata",
        "ab/cd/pkg-1.0+local-py3-none-any.whl",
        "ab/cd/torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl",
        "ab/cd/pkg-1.0.0b1+build.5-py3-none-any.whl",
    ],
)
def test_artifact_path_accepts_real_pypi_paths(path: str) -> None:
    assert validate_artifact_path(path) == path


# S10, S11, S56, S57, S58, S64
@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "ab/../../etc/passwd",
        "ab/..",
        "%2e%2e/x",
        "%2E%2E/x",
        "%252e%252e/x",
        ".%2e/x",
        "ab%2fcd",
        f"ab{_BACKSLASH}..{_BACKSLASH}x",
        f"ab/{_NUL}/x",
        f"ab/{_LF}/x",
        f"ab/cd{_CRLF}X-Injected: 1",
        "ab//cd",
        "ab/./cd",
        "/ab/cd",
        "//evil.com/x",
        f"{_BACKSLASH}evil.com/x",
        "@evil.com/x",
        ":80@evil.com/x",
        "ab/cd/",
        "ab/.hidden",
        "ab/cd?x=1",
        "ab/cd#frag",
        f"ab/cd/x.whl{_LF}",
        f"ab/cd/x{_ARABIC_THREE}.whl",
        "",
        "a/" * 600 + "x",
    ],
)
def test_artifact_path_rejects_traversal_and_odd_characters(path: str) -> None:
    with pytest.raises(ValueError, match="invalid artifact path"):
        validate_artifact_path(path)


# --- S13, S62: filename de tarball npm --------------------------------------------


@pytest.mark.parametrize(
    ("package", "filename"),
    [
        ("express", "express-4.18.2.tgz"),
        ("@types/node", "node-18.0.0.tgz"),
        ("JSONStream", "JSONStream-1.3.5.tgz"),
        ("pkg", "pkg-1.0.0-rc.1.tgz"),
        ("lodash.merge", "lodash.merge-4.6.2.tgz"),
        ("3to2", "3to2-1.0.0.tgz"),
    ],
)
def test_tarball_filename_accepts_npm_tarballs(package: str, filename: str) -> None:
    assert validate_tarball_filename(package, filename) == filename


@pytest.mark.parametrize(
    "filename",
    [
        "a/b.tgz",
        "../x.tgz",
        "..tgz",
        ".tgz",
        "x.tar",
        "x.tgz?y",
        "x.tgz#y",
        "x%2f.tgz",
        f"x{_NUL}.tgz",
        f"x{_BACKSLASH}y.tgz",
        f"x-1.tgz{_CRLF}X-Injected: 1",
        f"x-1.tgz{_LF}",
        "x-" + "1" * 250 + ".tgz",
        "",
    ],
)
def test_tarball_filename_rejects_unsafe_names(filename: str) -> None:
    with pytest.raises(ValueError, match="invalid tarball filename"):
        validate_tarball_filename("x", filename)


@pytest.mark.parametrize(
    ("package", "filename"),
    [
        ("lodash", "express-4.0.0.tgz"),
        ("lodash", "lodash.merge-4.6.2.tgz"),
        ("@types/node", "types-node-18.0.0.tgz"),
        ("@evil/node", "lodash-1.0.0.tgz"),
        ("express", "express.tgz"),
        ("express", "express-.tgz"),
        ("foo", "foo-bar-1.0.0.tgz"),
        ("a", "a-1..2.tgz"),
        ("node", "node-x.tgz"),
    ],
)
def test_tarball_filename_must_belong_to_the_package(package: str, filename: str) -> None:
    with pytest.raises(ValueError, match="invalid tarball filename"):
        validate_tarball_filename(package, filename)
