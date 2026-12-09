"""Lockfile, URLs, encabezados e instalación simulada del bench (D1-5, área 1 + S50-S52)."""

import getpass
import inspect
import json
import re
import socket
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import scenarios
from scenarios import (
    ArtifactNotFoundError,
    Ecosystem,
    Package,
    ProxyRewriteError,
    artifact_url,
    event_name,
    install,
    load_lockfile,
    metadata_url,
    request_headers,
)

PROXY = "http://localhost:8000"
LOCKFILE = Path(scenarios.__file__).with_name("packages.json")
PYPI_OK = {"requests": "2.32.5"}


def _write(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "packages.json"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _lockfile(tmp_path: Path, npm: object, pypi: object = PYPI_OK) -> Path:
    return _write(tmp_path, json.dumps({"npm": npm, "pypi": pypi}))


# --- S01 · validación del lockfile ---


@pytest.mark.parametrize(
    "version", ["^1.0.0", "~1", ">=2", "*", "latest", "", None, 4, "1.0", "1.x"]
)
def test_npm_version_must_be_exact(tmp_path: Path, version: object) -> None:
    path = _lockfile(tmp_path, {"lodash": version})
    with pytest.raises(ValueError, match=r"lodash.*version"):
        load_lockfile(path)


@pytest.mark.parametrize("version", [">=2.0", "~=2.0", "2.*", "", None, 2.0, "latest"])
def test_pypi_version_must_be_exact(tmp_path: Path, version: object) -> None:
    path = _lockfile(tmp_path, {"lodash": "4.17.21"}, {"requests": version})
    with pytest.raises(ValueError, match=r"requests.*version"):
        load_lockfile(path)


def test_duplicate_package_is_rejected(tmp_path: Path) -> None:
    raw = '{"npm": {"lodash": "4.17.21", "lodash": "4.17.20"}, "pypi": {"idna": "3.10"}}'
    with pytest.raises(ValueError, match=r"lodash.*duplicate"):
        load_lockfile(_write(tmp_path, raw))


def test_pypi_duplicate_after_normalization_is_rejected(tmp_path: Path) -> None:
    path = _lockfile(
        tmp_path,
        {"lodash": "4.17.21"},
        {"typing_extensions": "4.1.0", "Typing-Extensions": "4.1.0"},
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_lockfile(path)


def test_unknown_ecosystem_is_rejected(tmp_path: Path) -> None:
    raw = json.dumps({"npm": {"lodash": "4.17.21"}, "pypi": PYPI_OK, "cargo": {"serde": "1.0.0"}})
    with pytest.raises(ValueError, match=r"cargo.*ecosystem"):
        load_lockfile(_write(tmp_path, raw))


def test_more_than_ten_packages_is_rejected(tmp_path: Path) -> None:
    npm = {f"pkg-{index}": "1.0.0" for index in range(11)}
    with pytest.raises(ValueError, match="10"):
        load_lockfile(_lockfile(tmp_path, npm))


def test_lockfile_with_bom_is_rejected(tmp_path: Path) -> None:
    raw = json.dumps({"npm": {"lodash": "4.17.21"}, "pypi": PYPI_OK}).encode()
    with pytest.raises(ValueError, match="BOM"):
        load_lockfile(_write(tmp_path, b"\xef\xbb\xbf" + raw))


def test_lockfile_with_comments_is_rejected(tmp_path: Path) -> None:
    raw = '{\n  // fijado\n  "npm": {"lodash": "4.17.21"}, "pypi": {"idna": "3.10"}\n}'
    with pytest.raises(ValueError, match=r"packages\.json"):
        load_lockfile(_write(tmp_path, raw))


def test_valid_lockfile_is_loaded_in_order(tmp_path: Path) -> None:
    path = _lockfile(tmp_path, {"lodash": "4.17.21", "@types/node": "22.0.0"})
    lockfile = load_lockfile(path)
    assert [package.spec for package in lockfile["npm"]] == ["lodash@4.17.21", "@types/node@22.0.0"]
    assert lockfile["pypi"] == (Package("pypi", "requests", "2.32.5"),)


# --- S02 · el lockfile versionado ---


def test_versioned_lockfile_meets_rf1() -> None:
    lockfile = load_lockfile(LOCKFILE)
    npm_names = {package.name for package in lockfile["npm"]}
    assert "@types/node" in npm_names
    assert lockfile["pypi"]
    assert all(len(packages) <= 10 for packages in lockfile.values())


# --- S03 / S04 · URL de metadata ---


def test_npm_scoped_metadata_url() -> None:
    package = Package("npm", "@types/node", "22.0.0")
    assert metadata_url(package, None) == "https://registry.npmjs.org/@types%2fnode"
    assert metadata_url(package, PROXY) == f"{PROXY}/npm/@types%2fnode"


@pytest.mark.parametrize(
    "name", ["@Types/Node", "@types/../x", "@types/node/extra", "../etc", "", "Lodash", "a b"]
)
def test_invalid_npm_names_fail_before_building_url(name: str) -> None:
    with pytest.raises(ValueError, match="name"):
        Package("npm", name, "1.0.0")


@pytest.mark.parametrize("name", ["Typing_Extensions", "typing.extensions", "TYPING--EXTENSIONS"])
def test_pypi_metadata_url_is_normalized_with_trailing_slash(name: str) -> None:
    package = Package("pypi", name, "4.12.2")
    assert metadata_url(package, None) == "https://pypi.org/simple/typing-extensions/"
    assert metadata_url(package, PROXY + "/") == f"{PROXY}/pypi/simple/typing-extensions/"


@pytest.mark.parametrize("name", ["-requests", "requests/../x", "", "a b"])
def test_invalid_pypi_names_are_rejected(name: str) -> None:
    with pytest.raises(ValueError, match="name"):
        Package("pypi", name, "1.0.0")


# --- S05 · npm: tarball tal cual ---


def _packument(tarball: object = None, version: str = "1.0.0") -> bytes:
    dist = {} if tarball is None else {"tarball": tarball}
    return json.dumps({"versions": {version: {"dist": dist}}}).encode()


def test_npm_artifact_url_is_taken_from_metadata() -> None:
    package = Package("npm", "weird", "1.0.0")
    tarball = "https://registry.npmjs.org/weird/-/custom-name-final.tgz"
    url = metadata_url(package, None)
    assert artifact_url(package, _packument(tarball), url, None) == tarball


def test_no_hand_built_tarball_urls_in_source() -> None:
    assert "/-/" not in inspect.getsource(scenarios)


# --- S06 · PyPI: la wheel exacta ---


@pytest.fixture
def simple_index(fixtures: Path) -> bytes:
    return (fixtures / "simple-requests.json").read_bytes()


def test_pypi_picks_pure_wheel_of_pinned_version(simple_index: bytes) -> None:
    package = Package("pypi", "requests", "2.32.0")
    url = metadata_url(package, None)
    assert (
        artifact_url(package, simple_index, url, None)
        == "https://pypi.org/packages/dd/requests-2.32.0-py3-none-any.whl"
    )


def test_pypi_post_release_is_a_different_version(simple_index: bytes) -> None:
    package = Package("pypi", "requests", "2.32.0.post1")
    url = artifact_url(package, simple_index, metadata_url(package, None), None)
    assert url.endswith("requests-2.32.0.post1-py3-none-any.whl")


@pytest.mark.parametrize("version", ["2.31.0", "2.30.0"])
def test_pypi_yanked_wheel_is_not_used(simple_index: bytes, version: str) -> None:
    package = Package("pypi", "requests", version)
    with pytest.raises(ArtifactNotFoundError, match=f"requests@{version}"):
        artifact_url(package, simple_index, metadata_url(package, None), None)


# --- S07 · versión ausente o metadata rota ---


@pytest.mark.parametrize(
    "body",
    [
        _packument("https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz", version="1.0.0"),
        b'{"versions": {}}',
        _packument(None, version="4.17.21"),
        _packument(7, version="4.17.21"),
        b'{"error": "blocked"}',
        b"<html>Not Found</html>",
        b"",
    ],
)
def test_npm_missing_artifact_is_explicit(body: bytes) -> None:
    package = Package("npm", "lodash", "4.17.21")
    with pytest.raises(ArtifactNotFoundError, match=r"lodash@4\.17\.21"):
        artifact_url(package, body, metadata_url(package, None), None)


@pytest.mark.parametrize("body", [b'{"files": []}', b'{"meta": {}}', b"not json", b"[]"])
def test_pypi_missing_artifact_is_explicit(body: bytes) -> None:
    package = Package("pypi", "requests", "2.32.0")
    with pytest.raises(ArtifactNotFoundError, match=r"requests@2\.32\.0"):
        artifact_url(package, body, metadata_url(package, None), None)


# --- S08 · el proxy reescribió la URL hacia sí mismo (H6) ---


def test_proxy_artifact_still_pointing_upstream_is_an_error() -> None:
    package = Package("npm", "lodash", "4.17.21")
    body = _packument("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "4.17.21")
    with pytest.raises(ProxyRewriteError, match="no reescribió"):
        artifact_url(package, body, metadata_url(package, PROXY), PROXY)


def test_proxy_artifact_on_another_host_is_an_error() -> None:
    package = Package("npm", "lodash", "4.17.21")
    body = _packument("http://127.0.0.1:8001/npm/lodash/-/lodash-4.17.21.tgz", "4.17.21")
    with pytest.raises(ProxyRewriteError, match="proxy_base_url"):
        artifact_url(package, body, metadata_url(package, PROXY), PROXY)


def test_proxy_rewritten_artifact_is_accepted() -> None:
    package = Package("npm", "lodash", "4.17.21")
    tarball = f"{PROXY}/npm/lodash/-/lodash-4.17.21.tgz"
    body = _packument(tarball, "4.17.21")
    assert artifact_url(package, body, metadata_url(package, PROXY), PROXY) == tarball


def test_proxy_pypi_file_on_files_host_is_an_error(simple_index: bytes) -> None:
    package = Package("pypi", "requests", "2.32.0.post1")
    with pytest.raises(ProxyRewriteError, match="no reescribió"):
        artifact_url(package, simple_index, metadata_url(package, PROXY), PROXY)


# --- S09-S11 · encabezados ---


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
def test_direct_headers_never_carry_a_token(ecosystem: Ecosystem) -> None:
    assert "Authorization" not in request_headers(ecosystem, None)


def test_proxy_headers_carry_bearer_token() -> None:
    assert request_headers("npm", "abc123")["Authorization"] == "Bearer abc123"


@pytest.mark.parametrize("token", ["", "   ", "abc\r\nX-Evil: 1", "abc\n", "a b"])
def test_malformed_token_is_rejected(token: str) -> None:
    with pytest.raises(ValueError, match="token"):
        request_headers("npm", token)


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
def test_header_parity_between_targets(ecosystem: Ecosystem) -> None:
    direct = request_headers(ecosystem, None)
    proxy = request_headers(ecosystem, "abc123")
    proxy.pop("Authorization")
    assert direct == proxy
    assert {"Accept", "Accept-Encoding", "User-Agent"} <= direct.keys()


def test_user_agent_is_generic() -> None:
    agent = request_headers("npm", None)["User-Agent"]
    assert re.fullmatch(r"[A-Za-z0-9.-]+/[0-9.]+", agent)
    assert getpass.getuser().lower() not in agent.lower()
    assert socket.gethostname().lower() not in agent.lower()


# --- S50-S53 · instalación simulada ---


@dataclass
class FakeResponse:
    """Respuesta mínima con la forma que usa ``install``."""

    status_code: int = 200
    content: bytes | None = b"x"
    headers: Mapping[str, str] = field(default_factory=dict)


class FakeClock:
    """Reloj que solo avanza cuando el fake de red "tarda"."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeFetch:
    """Registra cada petición y responde según la URL."""

    def __init__(self, routes: dict[str, FakeResponse], clock: FakeClock, cost: float) -> None:
        self.routes = routes
        self.clock = clock
        self.cost = cost
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, url: str, name: str, headers: dict[str, str]) -> FakeResponse:
        self.calls.append((url, name, dict(headers)))
        self.clock.now += self.cost
        return self.routes[url]


LODASH = Package("npm", "lodash", "4.17.21")
CHALK = Package("npm", "chalk", "5.4.1")
TOKEN = "secret-token-xyz"  # noqa: S105 - token de prueba


def _npm_routes(base: str | None, artifact: FakeResponse | None = None) -> dict[str, FakeResponse]:
    routes: dict[str, FakeResponse] = {}
    for package in (LODASH, CHALK):
        root = f"{base}/npm" if base else "https://registry.npmjs.org"
        tarball = f"{root}/{package.name}/-/{package.name}-{package.version}.tgz"
        routes[metadata_url(package, base)] = FakeResponse(
            content=_packument(tarball, package.version),
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )
        routes[tarball] = artifact or FakeResponse(
            content=b"\x1f\x8b" * 50,
            headers={"Content-Type": "application/octet-stream", "Content-Length": "100"},
        )
    return routes


def test_install_time_covers_every_step() -> None:
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(None), clock, cost=0.010)
    result = install((LODASH, CHALK), fetch, None, None, clock=clock)
    assert result.ok
    assert result.error is None
    assert result.elapsed_ms == pytest.approx(40.0)
    assert len(fetch.calls) == 4


def test_install_measures_with_perf_counter_by_default() -> None:
    assert inspect.signature(install).parameters["clock"].default is time.perf_counter


def test_direct_install_goes_to_public_hosts_without_token() -> None:
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(None), clock, cost=0.0)
    install((LODASH, CHALK), fetch, None, None, clock=clock)
    assert all(url.startswith("https://registry.npmjs.org/") for url, _, _ in fetch.calls)
    assert all("Authorization" not in headers for _, _, headers in fetch.calls)


def test_proxy_install_sends_bearer_to_proxy_only() -> None:
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(PROXY), clock, cost=0.0)
    result = install((LODASH, CHALK), fetch, PROXY, TOKEN, clock=clock)
    assert result.ok
    assert all(url.startswith(f"{PROXY}/npm/") for url, _, _ in fetch.calls)
    assert all(headers["Authorization"] == f"Bearer {TOKEN}" for _, _, headers in fetch.calls)


def test_requests_are_grouped_by_step_name() -> None:
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(None), clock, cost=0.0)
    install((LODASH, CHALK), fetch, None, None, clock=clock)
    assert {name for _, name, _ in fetch.calls} == {"npm:metadata", "npm:artifact"}


def test_truncated_artifact_is_a_failure() -> None:
    truncated = FakeResponse(
        content=b"x" * 50,
        headers={"Content-Type": "application/octet-stream", "Content-Length": "100"},
    )
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(None, truncated), clock, cost=0.0)
    result = install((LODASH,), fetch, None, None, clock=clock)
    assert not result.ok
    assert result.error is not None
    assert "lodash@4.17.21" in result.error
    assert "Content-Length" in result.error


@pytest.mark.parametrize(
    "artifact",
    [
        FakeResponse(status_code=200, content=b""),
        FakeResponse(status_code=204, content=b""),
        FakeResponse(status_code=304, content=b""),
        FakeResponse(status_code=429, content=b"slow down"),
        FakeResponse(status_code=403, content=b'{"detail": "blocked"}'),
        FakeResponse(content=b'{"error": "x"}', headers={"Content-Type": "application/json"}),
    ],
)
def test_only_complete_200_artifacts_count_as_success(artifact: FakeResponse) -> None:
    clock = FakeClock()
    fetch = FakeFetch(_npm_routes(PROXY, artifact), clock, cost=0.0)
    result = install((LODASH,), fetch, PROXY, TOKEN, clock=clock)
    assert not result.ok
    assert result.error is not None
    assert TOKEN not in result.error


def test_metadata_error_with_200_is_a_failure() -> None:
    routes = _npm_routes(None)
    routes[metadata_url(LODASH, None)] = FakeResponse(content=b'{"error": "blocked"}')
    clock = FakeClock()
    result = install((LODASH,), FakeFetch(routes, clock, cost=0.0), None, None, clock=clock)
    assert not result.ok


def test_install_stops_at_first_failed_step() -> None:
    routes = _npm_routes(None)
    routes[metadata_url(LODASH, None)] = FakeResponse(status_code=404, content=b"nope")
    clock = FakeClock()
    fetch = FakeFetch(routes, clock, cost=0.0)
    install((LODASH, CHALK), fetch, None, None, clock=clock)
    assert len(fetch.calls) == 1


@pytest.mark.parametrize("step", ["metadata", "artifact"])
def test_transport_failure_without_body_is_a_failed_install(step: str) -> None:
    """Locust devuelve estado 0 y ``content=None`` si la conexión falla (DNS, reset)."""
    routes = _npm_routes(None)
    tarball = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
    url = metadata_url(LODASH, None) if step == "metadata" else tarball
    routes[url] = FakeResponse(status_code=0, content=None)
    clock = FakeClock()
    result = install((LODASH,), FakeFetch(routes, clock, cost=0.0), None, None, clock=clock)
    assert not result.ok
    assert result.error == f"lodash@4.17.21: HTTP 0 con 0 bytes en npm:{step}"


def test_event_names_keep_failures_apart() -> None:
    assert event_name("npm", ok=True) == "install:npm"
    assert event_name("pypi", ok=False) == "install:pypi:failed"
