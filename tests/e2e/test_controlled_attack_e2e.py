"""Pruebas E2E de ataque controlado con paquetes cebo (D2-3 / SEC-03).

Requiere el stack aislado de ``docker-compose.e2e.yml`` (Supply-Shield,
Verdaccio local sin uplinks, pypiserver local sin fallback y mock OSV)
previamente poblado con ``uv run python tests/e2e/env/seed_baits.py``.

Verifica con los cuatro gestores reales (``npm``, ``pnpm``, ``pip`` y ``uv``)
que cada regla de bloqueo tiene al menos un caso bloqueado y un caso permitido.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

pytestmark = [pytest.mark.integration, pytest.mark.e2e]

PROXY_URL = os.environ.get("SUPPLY_SHIELD_E2E_PROXY_URL", "http://127.0.0.1:8000").rstrip("/")
E2E_TOKEN = os.environ.get("SUPPLY_SHIELD_E2E_TOKEN", "ss_e2e_local_token")
_TIMEOUT_SECONDS = 90
_SHA256_RE = re.compile(r"sha256=([0-9a-f]{64})")


def _require_tool(name: str) -> str:
    """Devuelve la ruta absoluta de una herramienta CLI o falla con un mensaje claro."""
    resolved = shutil.which(name)
    if resolved is None:
        pytest.fail(f"Required CLI tool {name!r} is not available in PATH")
    return resolved


def _auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {E2E_TOKEN}"}


def _pypi_index_url() -> str:
    parts = urlsplit(PROXY_URL)
    return f"{parts.scheme}://token:{E2E_TOKEN}@{parts.netloc}/pypi/simple"


def _npmrc_content() -> str:
    parts = urlsplit(PROXY_URL)
    return (
        f"registry={PROXY_URL}/npm/\n"
        f"//{parts.netloc}/npm/:_authToken={E2E_TOKEN}\n"
        "always-auth=true\n"
        "audit=false\n"
        "fund=false\n"
    )


def _init_js_project(project_dir: Path) -> None:
    project_dir.mkdir(parents=True, exist_ok=True)
    manifest = {"name": "e2e-consumer", "version": "1.0.0", "private": True}
    (project_dir / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (project_dir / ".npmrc").write_text(_npmrc_content(), encoding="utf-8")


def _run_npm_install(
    project_dir: Path,
    spec: str,
    *,
    extra_args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    npm = _require_tool("npm")
    _init_js_project(project_dir)
    cache_dir = project_dir / ".npm-cache"
    return subprocess.run(  # noqa: S603
        [
            npm,
            "install",
            "--no-audit",
            "--no-fund",
            "--prefer-online",
            "--cache",
            str(cache_dir),
            *extra_args,
            spec,
        ],
        cwd=project_dir,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )


def _run_pnpm_install(
    project_dir: Path,
    spec: str,
    *,
    extra_args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    pnpm = _require_tool("pnpm")
    _init_js_project(project_dir)
    store_dir = project_dir / ".pnpm-store"
    cache_dir = project_dir / ".pnpm-cache"
    env = {
        **os.environ,
        "CI": "true",
        "npm_config_cache_dir": str(cache_dir),
        "XDG_CACHE_HOME": str(cache_dir),
    }
    return subprocess.run(  # noqa: S603
        [
            pnpm,
            "add",
            "--ignore-workspace",
            "--store-dir",
            str(store_dir),
            *extra_args,
            spec,
        ],
        cwd=project_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )


def _run_js_install(
    manager: str,
    project_dir: Path,
    spec: str,
    *,
    extra_args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    if manager == "npm":
        return _run_npm_install(project_dir, spec, extra_args=extra_args)
    if manager == "pnpm":
        return _run_pnpm_install(project_dir, spec, extra_args=extra_args)
    msg = f"Unsupported JS package manager: {manager}"
    raise ValueError(msg)


def _venv_executable(venv_dir: Path, name: str) -> Path:
    scripts = venv_dir / "Scripts" / f"{name}.exe"
    if scripts.exists():
        return scripts
    return venv_dir / "bin" / name


def _create_venv(venv_dir: Path, *, seed: bool) -> Path:
    uv = _require_tool("uv")
    cmd = [uv, "venv", str(venv_dir)]
    if seed:
        cmd.append("--seed")
    result = subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )
    assert result.returncode == 0, f"uv venv failed: {result.stderr or result.stdout}"
    return venv_dir


def _run_pip_install(
    work_dir: Path,
    pip_bin: Path,
    spec: str,
    *,
    extra_args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    target = work_dir / "site-packages"
    cmd = [
        str(pip_bin),
        "install",
        "--index-url",
        _pypi_index_url(),
        "--no-cache-dir",
        "--no-deps",
        "--disable-pip-version-check",
        "--target",
        str(target),
        *extra_args,
        spec,
    ]
    return subprocess.run(  # noqa: S603
        cmd,
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )


def _run_uv_install(
    work_dir: Path,
    spec: str,
) -> subprocess.CompletedProcess[str]:
    uv = _require_tool("uv")
    venv_dir = _create_venv(work_dir / ".venv", seed=False)
    python_bin = _venv_executable(venv_dir, "python")
    return subprocess.run(  # noqa: S603
        [
            uv,
            "pip",
            "install",
            "--python",
            str(python_bin),
            "--index-url",
            _pypi_index_url(),
            "--no-cache",
            spec,
        ],
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )


def _installed_js_version(project_dir: Path, package_name: str) -> str:
    pkg_json = project_dir / "node_modules" / Path(*package_name.split("/")) / "package.json"
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    version = data.get("version")
    assert isinstance(version, str)
    return version


def _installed_python_version(work_dir: Path, manager: str, module_name: str) -> str:
    if manager == "pip":
        init_py = work_dir / "site-packages" / module_name / "__init__.py"
    else:
        venv_dir = work_dir / ".venv"
        candidates = list(venv_dir.glob(f"**/site-packages/{module_name}/__init__.py"))
        assert candidates, f"Installed module {module_name} not found under {venv_dir}"
        init_py = candidates[0]
    match = re.search(r'__version__\s*=\s*"([^"]+)"', init_py.read_text(encoding="utf-8"))
    assert match is not None, f"Could not read __version__ from {init_py}"
    return match.group(1)


@pytest.fixture(scope="module")
def e2e_stack_ready() -> str:
    """Comprueba que el proxy del stack E2E responde antes de lanzar las instalaciones."""
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(f"{PROXY_URL}/healthz")
    except httpx.HTTPError as error:
        pytest.fail(
            f"Supply-Shield E2E proxy is not reachable at {PROXY_URL}. "
            f"Start docker-compose.e2e.yml and run seed_baits.py first. Error: {error}"
        )
    assert resp.status_code == httpx.codes.OK
    return PROXY_URL


@pytest.fixture(scope="module")
def seeded_pip(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Venv aislado con pip para ejecutar instalaciones limpias sin contaminar el entorno."""
    venv_dir = _create_venv(tmp_path_factory.mktemp("pip-runner") / ".venv", seed=True)
    pip_bin = _venv_executable(venv_dir, "pip")
    assert pip_bin.exists(), f"pip executable not found at {pip_bin}"
    return pip_bin


# ---------------------------------------------------------------------------
# Verificación directa de encabezados y respuestas HTTP 403 del proxy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tarball_path", "expected_rule"),
    [
        ("/npm/lodahs/-/lodahs-1.0.0.tgz", "typosquatting"),
        ("/npm/e2e-postinstall-bait/-/e2e-postinstall-bait-1.0.0.tgz", "install_scripts"),
        (
            "/npm/@empresa/internal-utils/-/internal-utils-1.0.0.tgz",
            "dependency_confusion",
        ),
        ("/npm/e2e-cooldown-bait/-/e2e-cooldown-bait-2.0.0.tgz", "cooldown"),
        ("/npm/e2e-vuln-bait/-/e2e-vuln-bait-1.0.0.tgz", "vulnerability"),
        ("/npm/e2e-malware-bait/-/e2e-malware-bait-1.0.0.tgz", "known_malware"),
    ],
)
def test_npm_direct_tarball_blocked_with_rule_and_header(
    e2e_stack_ready: str,
    tarball_path: str,
    expected_rule: str,
) -> None:
    """Pedir directo un tarball cebo responde 403 con header y motivo de la regla."""
    with httpx.Client(base_url=e2e_stack_ready, timeout=20.0) as client:
        response = client.get(tarball_path, headers=_auth_headers())
    assert response.status_code == httpx.codes.FORBIDDEN
    assert response.headers.get("X-Supply-Shield-Decision") == "block"
    assert expected_rule in response.text


@pytest.mark.parametrize(
    ("artifact_path", "expected_rule"),
    [
        ("/pypi/packages/reqeusts-1.0.0-py3-none-any.whl", "typosquatting"),
        ("/pypi/packages/empresa_internal_sdk-1.0.0-py3-none-any.whl", "dependency_confusion"),
        ("/pypi/packages/e2e_vuln_bait-1.0.0-py3-none-any.whl", "vulnerability"),
        ("/pypi/packages/e2e_malware_bait-1.0.0-py3-none-any.whl", "known_malware"),
    ],
)
def test_pypi_direct_artifact_blocked_with_rule_and_header(
    e2e_stack_ready: str,
    artifact_path: str,
    expected_rule: str,
) -> None:
    """Pedir directo un wheel cebo responde 403 con header y motivo de la regla."""
    with httpx.Client(base_url=e2e_stack_ready, timeout=20.0) as client:
        response = client.get(artifact_path, headers=_auth_headers())
    assert response.status_code == httpx.codes.FORBIDDEN
    assert response.headers.get("X-Supply-Shield-Decision") == "block"
    assert expected_rule in response.text


# ---------------------------------------------------------------------------
# Ecosistema npm: npm y pnpm
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("manager", ["npm", "pnpm"])
def test_js_clean_package_installs(
    e2e_stack_ready: str,
    tmp_path: Path,
    manager: str,
) -> None:
    """Caso limpio permitido: npm y pnpm instalan e2e-clean-pkg@1.0.0 sin incidencias."""
    _ = e2e_stack_ready
    result = _run_js_install(manager, tmp_path / manager, "e2e-clean-pkg@1.0.0")
    assert result.returncode == 0, f"{manager} failed: {result.stderr}\n{result.stdout}"
    assert _installed_js_version(tmp_path / manager, "e2e-clean-pkg") == "1.0.0"


_JS_BLOCK_SIGNALS = (
    "403",
    "etarget",
    "enotarget",
    "notarget",
    "no matching version",
    "err_pnpm_no_matching_version",
    "err_pnpm_no_versions",
    "no versions available",
    "err_pnpm_fetch_403",
    "blocked",
)

_PYPI_BLOCK_SIGNALS = (
    "403",
    "no matching distribution",
    "could not find a version",
    "no solution found",
    "has no versions",
    "was not found in the package registry",
    "blocked",
)


def _js_package_name_from_spec(spec: str) -> str:
    if spec.startswith("@"):
        return spec.rsplit("@", 1)[0]
    return spec.split("@", 1)[0]


def _python_module_name_from_spec(spec: str) -> str:
    return spec.split("==", 1)[0].replace("-", "_")


@pytest.mark.parametrize("manager", ["npm", "pnpm"])
@pytest.mark.parametrize(
    "spec",
    [
        "lodahs@1.0.0",
        "e2e-postinstall-bait@1.0.0",
        "@empresa/internal-utils@1.0.0",
        "e2e-cooldown-bait@2.0.0",
        "e2e-vuln-bait@1.0.0",
        "e2e-malware-bait@1.0.0",
    ],
)
def test_js_bait_packages_are_blocked(
    e2e_stack_ready: str,
    tmp_path: Path,
    manager: str,
    spec: str,
) -> None:
    """Cada paquete cebo npm es bloqueado al instalar con npm y pnpm."""
    _ = e2e_stack_ready
    project_dir = tmp_path / manager
    result = _run_js_install(manager, project_dir, spec, extra_args=("--ignore-scripts",))
    combined = f"{result.stderr}\n{result.stdout}"
    lowered = combined.lower()
    assert result.returncode != 0, (
        f"Expected {manager} to block {spec}, but install succeeded:\n{result.stdout}"
    )
    assert "unexpected argument" not in lowered, (
        f"{manager} failed due to CLI usage error instead of proxy block:\n{combined}"
    )
    assert any(signal in lowered for signal in _JS_BLOCK_SIGNALS), (
        f"Expected proxy block/filtered-version signal from {manager} for {spec}:\n{combined}"
    )
    package_name = _js_package_name_from_spec(spec)
    pkg_json = project_dir / "node_modules" / Path(*package_name.split("/")) / "package.json"
    assert not pkg_json.exists(), f"{spec} should not have been installed at {pkg_json}"


@pytest.mark.parametrize("manager", ["npm", "pnpm"])
@pytest.mark.parametrize(
    ("package", "expected_safe_version"),
    [
        ("e2e-cooldown-bait", "1.0.0"),
        ("e2e-vuln-bait", "2.0.0"),
    ],
)
def test_js_unpinned_install_selects_safe_version(
    e2e_stack_ready: str,
    tmp_path: Path,
    manager: str,
    package: str,
    expected_safe_version: str,
) -> None:
    """Sin versión fija, npm y pnpm omiten la versión bloqueada y eligen la segura."""
    _ = e2e_stack_ready
    work_dir = tmp_path / f"{manager}-{package}"
    result = _run_js_install(manager, work_dir, package)
    assert result.returncode == 0, (
        f"{manager} failed on {package}: {result.stderr}\n{result.stdout}"
    )
    assert _installed_js_version(work_dir, package) == expected_safe_version


# ---------------------------------------------------------------------------
# Ecosistema PyPI: pip y uv
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("manager", ["pip", "uv"])
def test_pypi_clean_package_installs(
    e2e_stack_ready: str,
    seeded_pip: Path,
    tmp_path: Path,
    manager: str,
) -> None:
    """Caso limpio permitido: pip y uv instalan e2e-clean-pkg==1.0.0."""
    _ = e2e_stack_ready
    work_dir = tmp_path / manager
    work_dir.mkdir()
    result = (
        _run_pip_install(work_dir, seeded_pip, "e2e-clean-pkg==1.0.0")
        if manager == "pip"
        else _run_uv_install(work_dir, "e2e-clean-pkg==1.0.0")
    )
    assert result.returncode == 0, f"{manager} failed: {result.stderr}\n{result.stdout}"
    assert _installed_python_version(work_dir, manager, "e2e_clean_pkg") == "1.0.0"


def test_pip_clean_package_respects_require_hashes_and_sdist(
    e2e_stack_ready: str,
    seeded_pip: Path,
    tmp_path: Path,
) -> None:
    """Verifica integridad byte a byte con ``--require-hashes`` y soporte de sdist."""
    with httpx.Client(base_url=e2e_stack_ready, timeout=20.0) as client:
        index = client.get("/pypi/simple/e2e-clean-pkg/", headers=_auth_headers())
    assert index.status_code == httpx.codes.OK
    hashes = list(dict.fromkeys(_SHA256_RE.findall(index.text)))
    assert hashes, f"No sha256 hashes found in simple index: {index.text}"

    req_file = tmp_path / "requirements.txt"
    hash_lines = " \\\n".join(f"    --hash=sha256:{digest}" for digest in hashes)
    req_file.write_text(f"e2e-clean-pkg==1.0.0 \\\n{hash_lines}\n", encoding="utf-8")

    hashed_dir = tmp_path / "hashed"
    hashed_dir.mkdir()
    hashed = _run_pip_install(
        hashed_dir,
        seeded_pip,
        str(req_file),
        extra_args=("--require-hashes", "-r"),
    )
    assert hashed.returncode == 0, f"pip --require-hashes failed: {hashed.stderr}\n{hashed.stdout}"
    assert _installed_python_version(hashed_dir, "pip", "e2e_clean_pkg") == "1.0.0"

    sdist_dir = tmp_path / "sdist"
    sdist_dir.mkdir()
    sdist = _run_pip_install(
        sdist_dir,
        seeded_pip,
        "e2e-clean-pkg==1.0.0",
        extra_args=("--no-binary", ":all:", "--no-build-isolation"),
    )
    assert sdist.returncode == 0, f"pip sdist install failed: {sdist.stderr}\n{sdist.stdout}"
    assert _installed_python_version(sdist_dir, "pip", "e2e_clean_pkg") == "1.0.0"


@pytest.mark.parametrize("manager", ["pip", "uv"])
@pytest.mark.parametrize(
    "spec",
    [
        "reqeusts==1.0.0",
        "empresa-internal-sdk==1.0.0",
        "e2e-vuln-bait==1.0.0",
        "e2e-malware-bait==1.0.0",
    ],
)
def test_pypi_bait_packages_are_blocked(
    e2e_stack_ready: str,
    seeded_pip: Path,
    tmp_path: Path,
    manager: str,
    spec: str,
) -> None:
    """Cada paquete cebo PyPI es bloqueado al instalar con pip y uv."""
    _ = e2e_stack_ready
    work_dir = tmp_path / manager
    work_dir.mkdir()
    result = (
        _run_pip_install(work_dir, seeded_pip, spec)
        if manager == "pip"
        else _run_uv_install(work_dir, spec)
    )
    combined = f"{result.stderr}\n{result.stdout}"
    lowered = combined.lower()
    assert result.returncode != 0, (
        f"Expected {manager} to block {spec}, but install succeeded:\n{result.stdout}"
    )
    assert any(signal in lowered for signal in _PYPI_BLOCK_SIGNALS), (
        f"Expected proxy block/filtered-version signal from {manager} for {spec}:\n{combined}"
    )
    module_name = _python_module_name_from_spec(spec)
    installed = list(work_dir.glob(f"**/site-packages/{module_name}/__init__.py"))
    assert not installed, f"{spec} should not have been installed: {installed}"


@pytest.mark.parametrize("manager", ["pip", "uv"])
def test_pypi_unpinned_vulnerable_package_selects_fixed_version(
    e2e_stack_ready: str,
    seeded_pip: Path,
    tmp_path: Path,
    manager: str,
) -> None:
    """Sin versión fija, pip y uv omiten e2e-vuln-bait 1.0.0 y eligen 2.0.0."""
    _ = e2e_stack_ready
    work_dir = tmp_path / manager
    work_dir.mkdir()
    result = (
        _run_pip_install(work_dir, seeded_pip, "e2e-vuln-bait")
        if manager == "pip"
        else _run_uv_install(work_dir, "e2e-vuln-bait")
    )
    assert result.returncode == 0, f"{manager} failed: {result.stderr}\n{result.stdout}"
    assert _installed_python_version(work_dir, manager, "e2e_vuln_bait") == "2.0.0"
