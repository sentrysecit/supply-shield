"""Demo final de T-1: instalaciones reales contra el laboratorio local del proxy.

La demo levanta el stack aislado de ``docker-compose.e2e.yml`` (Verdaccio, pypiserver
y mock OSV locales), siembra los paquetes cebo y luego corre cuatro casos reales con
``npm`` y ``uv``: un paquete limpio permitido, un typosquat bloqueado, una
vulnerabilidad critica bloqueada y una version recien publicada bloqueada por
``cooldown``. Cada caso se comprueba tambien contra el proxy con httpx, y la demo
termina mostrando el SBOM del lockfile de prueba y las metricas de Prometheus.

Ninguna peticion sale de la maquina: los gestores de paquetes apuntan al proxy del
laboratorio y el proxy solo habla con Verdaccio, pypiserver y el mock OSV (nunca con
registry.npmjs.org ni con pypi.org). La salida se imprime en vivo y se guarda en
``<output-dir>`` como ``transcript.txt`` y ``transcript.jsonl`` (un objeto
``{"t": segundos, "line": texto}`` por linea), que consume
``scripts/render_demo_video.py``. El token del laboratorio solo aparece enmascarado.

Codigos de salida: 0 todo como se esperaba, 1 un paso no coincidio o falta una
herramienta con ``--require-tools``, 2 no hay Docker para levantar el laboratorio.

Uso::

    uv run python scripts/demo.py [--keep] [--output-dir .demo] [--require-tools]
"""

from __future__ import annotations

import argparse
import asyncio
import asyncio.subprocess
import json
import os
import re
import shutil
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict

from supply_shield.core.enums import DecisionAction

# La demo solo lee una parte de la respuesta de /api/v1/scan: los modelos ignoran los
# campos que no usa para no acoplarse al contrato completo de la API.
SCAN_MODEL_CONFIG: Final = ConfigDict(frozen=True)

COMPOSE_FILE: Final = "docker-compose.e2e.yml"
SEED_SCRIPT: Final = "tests/e2e/env/seed_baits.py"
DEMO_LOCKFILE: Final = "tests/unit/fixtures/lockfiles/package-lock-v3.json"
DEFAULT_PROXY_URL: Final = "http://127.0.0.1:8000"
# Token del laboratorio aislado, publico en tests/e2e/env/projects.e2e.yaml; el entorno
# puede sobreescribirlo con SUPPLY_SHIELD_E2E_TOKEN, como en la suite e2e.
DEFAULT_LAB_TOKEN: Final = "ss_e2e_local_token"  # noqa: S105
TOKEN_ENV_VAR: Final = "SUPPLY_SHIELD_E2E_TOKEN"  # noqa: S105
INSTALL_TIMEOUT_SECONDS: Final = 120
MASKED_TOKEN_CHARS: Final = 3
ALLOWED_PROXY_HOSTS: Final = frozenset({"127.0.0.1", "localhost"})
DECISION_HEADER: Final = "X-Supply-Shield-Decision"
SECRET_PATTERNS: Final = ("Bearer ",)
METRIC_PREFIXES: Final = (
    "supply_shield_decisions",
    "supply_shield_rejected_requests",
    "supply_shield_findings",
)
RULE_PREFIX: Final = "Regla: "
OUTCOME_LABELS: Final = {"block": "BLOCKED", "allow": "ALLOWED", "other": "OTHER"}

# Senales con las que npm y pip anuncian un bloqueo del proxy, copiadas de
# tests/e2e/test_controlled_attack_e2e.py para que la demo juzgue igual que el e2e.
JS_BLOCK_SIGNALS: Final = (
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
PYPI_BLOCK_SIGNALS: Final = (
    "403",
    "no matching distribution",
    "could not find a version",
    "no solution found",
    "has no versions",
    "was not found in the package registry",
    "blocked",
)

EXIT_OK: Final = 0
EXIT_MISMATCH: Final = 1
EXIT_NO_DOCKER: Final = 2

_VERSION_RE: Final = re.compile(r'__version__\s*=\s*"([^"]+)"')


@dataclass(frozen=True, slots=True)
class InstallCase:
    """Una instalacion real con npm o uv contra el proxy del laboratorio."""

    manager: str
    spec: str
    expect: str
    expect_version: str | None = None


@dataclass(frozen=True, slots=True)
class CheckCase:
    """Una consulta al proxy cuya respuesta se compara con la esperada."""

    path: str
    expect: str
    expect_rule: str | None = None


@dataclass(frozen=True, slots=True)
class DemoStep:
    """Un paso de la demo: instalaciones reales y consultas al proxy."""

    title: str
    installs: tuple[InstallCase, ...] = ()
    checks: tuple[CheckCase, ...] = ()


DEMO_STEPS: Final = (
    DemoStep(
        title="STEP 1 - Paquete limpio permitido (npm y PyPI)",
        installs=(
            InstallCase("npm", "e2e-clean-pkg@1.0.0", "allow", "1.0.0"),
            InstallCase("uv", "e2e-clean-pkg==1.0.0", "allow", "1.0.0"),
        ),
        checks=(
            CheckCase("/npm/e2e-clean-pkg", "allow"),
            CheckCase("/pypi/simple/e2e-clean-pkg/", "allow"),
        ),
    ),
    DemoStep(
        title="STEP 2 - Typosquat lodahs bloqueado (npm y PyPI)",
        installs=(
            InstallCase("npm", "lodahs@1.0.0", "block"),
            InstallCase("uv", "reqeusts==1.0.0", "block"),
        ),
        checks=(
            CheckCase("/npm/lodahs/-/lodahs-1.0.0.tgz", "block", "typosquatting"),
            CheckCase("/pypi/packages/reqeusts-1.0.0-py3-none-any.whl", "block", "typosquatting"),
        ),
    ),
    DemoStep(
        title="STEP 3 - Vulnerabilidad critica bloqueada (npm y PyPI)",
        installs=(
            InstallCase("npm", "e2e-vuln-bait@1.0.0", "block"),
            InstallCase("uv", "e2e-vuln-bait==1.0.0", "block"),
        ),
        checks=(
            CheckCase("/npm/e2e-vuln-bait/-/e2e-vuln-bait-1.0.0.tgz", "block", "vulnerability"),
            CheckCase(
                "/pypi/packages/e2e_vuln_bait-1.0.0-py3-none-any.whl", "block", "vulnerability"
            ),
        ),
    ),
    DemoStep(
        title="STEP 4 - Version recien publicada bloqueada por cooldown",
        installs=(
            InstallCase("npm", "e2e-cooldown-bait@2.0.0", "block"),
            InstallCase("npm", "e2e-cooldown-bait", "allow", "1.0.0"),
        ),
        checks=(
            CheckCase("/npm/e2e-cooldown-bait/-/e2e-cooldown-bait-2.0.0.tgz", "block", "cooldown"),
            CheckCase("/npm/e2e-cooldown-bait/-/e2e-cooldown-bait-1.0.0.tgz", "allow"),
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class CommandOutcome:
    """Resultado de un comando: codigo de salida y salida capturada."""

    returncode: int
    output: str


CommandRunner = Callable[[Sequence[str], Path], Awaitable[CommandOutcome]]


def _decode(raw: bytes | None) -> str:
    """Convierte la salida de un proceso en texto, tolerando bytes raros."""
    return "" if raw is None else raw.decode("utf-8", errors="replace")


async def _default_runner(command: Sequence[str], cwd: Path) -> CommandOutcome:
    """Ejecuta un comando real capturando su salida, que nunca se registra."""
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), INSTALL_TIMEOUT_SECONDS)
    except TimeoutError:
        process.kill()
        await process.wait()
        timeout = f"timeout after {INSTALL_TIMEOUT_SECONDS} s"
        return CommandOutcome(returncode=-1, output=timeout)
    code = -1 if process.returncode is None else process.returncode
    return CommandOutcome(returncode=code, output=f"{_decode(stderr)}\n{_decode(stdout)}")


@dataclass(frozen=True, slots=True)
class DemoOptions:
    """Todo lo que la demo necesita, inyectable para las pruebas unitarias."""

    proxy_url: str = DEFAULT_PROXY_URL
    lab_token: str = DEFAULT_LAB_TOKEN
    keep: bool = False
    output_dir: Path = Path(".demo")
    require_tools: bool = False
    docker: str | None = None
    npm: str | None = None
    uv: str | None = None
    run_command: CommandRunner = _default_runner
    transport: httpx.AsyncBaseTransport | None = None


class ScanPackage(BaseModel):
    """Paquete de un resultado del escaneo de lockfile."""

    model_config = SCAN_MODEL_CONFIG

    name: str
    version: str


class ScanDecision(BaseModel):
    """Decision de la politica para un paquete escaneado."""

    model_config = SCAN_MODEL_CONFIG

    action: str


class ScanPackageResult(BaseModel):
    """Un paquete del lockfile con su decision."""

    model_config = SCAN_MODEL_CONFIG

    package: ScanPackage
    decision: ScanDecision


class LockfileScan(BaseModel):
    """Lo que la demo lee de la respuesta de POST /api/v1/scan."""

    model_config = SCAN_MODEL_CONFIG

    sbom: dict[str, object]
    results: tuple[ScanPackageResult, ...]
    blocked: bool


class Recorder:
    """Imprime la salida de la demo y guarda cada linea con su segundo."""

    def __init__(self) -> None:
        self._started = time.monotonic()
        self._records: list[tuple[float, str]] = []

    def emit(self, line: str = "") -> None:
        """Escribe una linea en la terminal y la guarda para la transcripcion."""
        print(line)
        self._records.append((time.monotonic() - self._started, line))

    def secret_position(self, token: str) -> int | None:
        """Numero de la primera linea que filtraria el token del laboratorio."""
        for number, (_, line) in enumerate(self._records, start=1):
            leaked = bool(token) and token in line
            if leaked or any(pattern in line for pattern in SECRET_PATTERNS):
                return number
        return None

    def write(self, output_dir: Path) -> None:
        """Deja transcript.txt y transcript.jsonl en el directorio de salida."""
        output_dir.mkdir(parents=True, exist_ok=True)
        text = "".join(f"{line}\n" for _, line in self._records)
        (output_dir / "transcript.txt").write_text(text, encoding="utf-8")
        payload = "".join(
            json.dumps({"t": round(moment, 3), "line": line}) + "\n"
            for moment, line in self._records
        )
        (output_dir / "transcript.jsonl").write_text(payload, encoding="utf-8")


def mask_token(token: str) -> str:
    """Muestra el principio del token y oculta el resto en la transcripcion."""
    if len(token) <= MASKED_TOKEN_CHARS:
        return "***"
    return f"{token[:MASKED_TOKEN_CHARS]}***"


def _is_loopback(url: str) -> bool:
    """Comprueba que la URL apunta al laboratorio de esta maquina."""
    return urlsplit(url).hostname in ALLOWED_PROXY_HOSTS


def _js_package_name(spec: str) -> str:
    """Nombre de paquete de un spec npm, con o sin version."""
    if spec.startswith("@"):
        return spec.rsplit("@", 1)[0]
    return spec.split("@", 1)[0]


def _python_module_name(spec: str) -> str:
    """Nombre de modulo de un spec pip (guiones a guiones bajos, sin version)."""
    return spec.split("==", 1)[0].replace("-", "_")


def _venv_python(venv_dir: Path) -> Path:
    """Ruta al interprete del venv, en Windows o en POSIX."""
    windows = venv_dir / "Scripts" / "python.exe"
    return windows if windows.exists() else venv_dir / "bin" / "python"


def _pypi_index_url(options: DemoOptions) -> str:
    """Index URL de pip apuntando al proxy del laboratorio."""
    parts = urlsplit(options.proxy_url)
    return f"{parts.scheme}://token:{options.lab_token}@{parts.netloc}/pypi/simple"


def _rule_from_body(body: str) -> str | None:
    """Regla que aparece en el mensaje de bloqueo del proxy, si la hay."""
    for line in body.splitlines():
        if line.startswith(RULE_PREFIX):
            return line[len(RULE_PREFIX) :].strip()
    return None


def _outcome(status_code: int, decision: str | None) -> str:
    """Clasifica una respuesta: block, allow u other (ninguna de las dos)."""
    if decision == DecisionAction.BLOCK.value:
        return "block"
    allowed = (DecisionAction.ALLOW.value, DecisionAction.WARN.value, None)
    if status_code == httpx.codes.OK and decision in allowed:
        return "allow"
    return "other"


def _mismatch_reason(check: CheckCase, outcome: str, rule: str | None) -> str | None:
    """Explica por que una respuesta no es la esperada, o None si coincide."""
    if outcome != check.expect:
        return f"se esperaba {check.expect}"
    if check.expect_rule is not None and (rule is None or check.expect_rule not in rule):
        return f"se esperaba la regla {check.expect_rule}"
    return None


def _has_block_signal(manager: str, output: str) -> bool:
    """Reconoce en la salida del gestor un bloqueo del proxy, no un error de uso."""
    signals = JS_BLOCK_SIGNALS if manager == "npm" else PYPI_BLOCK_SIGNALS
    return any(signal in output for signal in signals)


def _installed_version(project: Path, install: InstallCase) -> str | None:
    """Version que quedo instalada, leida del package.json o del modulo."""
    if install.manager == "npm":
        name = _js_package_name(install.spec)
        manifest = project / "node_modules" / Path(*name.split("/")) / "package.json"
        if not manifest.is_file():
            return None
        data: object = json.loads(manifest.read_text(encoding="utf-8"))
        version = data.get("version") if isinstance(data, dict) else None
        return version if isinstance(version, str) else None
    module = _python_module_name(install.spec)
    candidates = sorted((project / ".venv").glob(f"**/site-packages/{module}/__init__.py"))
    if not candidates:
        return None
    match = _VERSION_RE.search(candidates[0].read_text(encoding="utf-8"))
    return match.group(1) if match else None


async def _run_npm_install(
    install: InstallCase, project: Path, options: DemoOptions
) -> CommandOutcome:
    """Escribe el proyecto npm y ejecuta la instalacion contra el proxy."""
    parts = urlsplit(options.proxy_url)
    (project / "package.json").write_text(
        json.dumps({"name": "demo-consumer", "version": "1.0.0", "private": True}),
        encoding="utf-8",
    )
    (project / ".npmrc").write_text(
        f"registry={options.proxy_url}/npm/\n"
        f"//{parts.netloc}/npm/:_authToken={options.lab_token}\n"
        "always-auth=true\naudit=false\nfund=false\n",
        encoding="utf-8",
    )
    npm = options.npm or "npm"
    return await options.run_command(
        (
            npm,
            "install",
            "--no-audit",
            "--no-fund",
            "--prefer-online",
            "--cache",
            str(project / ".npm-cache"),
            install.spec,
        ),
        project,
    )


async def _run_uv_install(
    install: InstallCase, project: Path, options: DemoOptions
) -> CommandOutcome:
    """Crea un venv e instala con uv contra el indice del proxy."""
    uv = options.uv or "uv"
    venv_dir = project / ".venv"
    created = await options.run_command((uv, "venv", str(venv_dir)), project)
    if created.returncode != 0:
        return created
    return await options.run_command(
        (
            uv,
            "pip",
            "install",
            "--python",
            str(_venv_python(venv_dir)),
            "--index-url",
            _pypi_index_url(options),
            "--no-cache",
            install.spec,
        ),
        project,
    )


class Demo:
    """Ejecuta la demo paso a paso contra el laboratorio local."""

    def __init__(self, options: DemoOptions, recorder: Recorder) -> None:
        self._options = options
        self._recorder = recorder
        self._repo_root = Path(__file__).resolve().parent.parent
        self._lab_running = False

    async def run(self) -> int:
        """Corre la demo completa y devuelve su codigo de salida."""
        code = await self._start_lab()
        if code != EXIT_OK:
            return code
        async with self._proxy_client() as client:
            for step in DEMO_STEPS:
                if not await self._run_step(client, step):
                    return EXIT_MISMATCH
            if not await self._scan_lockfile(client):
                return EXIT_MISMATCH
            if not await self._show_metrics(client):
                return EXIT_MISMATCH
        return EXIT_OK

    async def stop_lab(self) -> None:
        """Baja el stack del laboratorio, salvo con --keep."""
        if not self._lab_running:
            return
        self._lab_running = False
        self._recorder.emit()
        self._recorder.emit("STEP 7 - Apagar el laboratorio")
        if self._options.keep:
            self._recorder.emit("  docker compose down: omitido (--keep)")
            return
        docker = self._options.docker or "docker"
        result = await self._options.run_command(
            (docker, "compose", "-f", COMPOSE_FILE, "down", "-v"), self._repo_root
        )
        verdict = "ok" if result.returncode == 0 else f"fallo (exit {result.returncode})"
        self._recorder.emit(f"  docker compose down: {verdict}")

    def _proxy_client(self) -> httpx.AsyncClient:
        """Cliente contra el proxy del laboratorio, siempre con el token del lab."""
        return httpx.AsyncClient(
            transport=self._options.transport,
            base_url=self._options.proxy_url,
            headers={"Authorization": f"Bearer {self._options.lab_token}"},
            timeout=httpx.Timeout(30.0),
        )

    async def _start_lab(self) -> int:
        """Levanta el laboratorio y siembra los cebos; 2 si no hay Docker."""
        self._recorder.emit("STEP 0 - Laboratorio local aislado")
        docker = self._options.docker
        if docker is None:
            self._recorder.emit("  docker: no esta en PATH")
            self._recorder.emit(
                "  SKIPPED: la demo necesita Docker para levantar el laboratorio local"
            )
            print(
                "demo: docker no esta en PATH; la demo necesita Docker para el laboratorio "
                "aislado (Verdaccio, pypiserver y mock OSV). Ejecutala donde haya Docker "
                "o revisa el job Demo de la CI.",
                file=sys.stderr,
            )
            return EXIT_NO_DOCKER
        self._recorder.emit(f"  docker: {docker}")
        up = await self._options.run_command(
            (docker, "compose", "-f", COMPOSE_FILE, "up", "-d", "--build", "--wait"),
            self._repo_root,
        )
        if up.returncode != 0:
            self._recorder.emit(f"  docker compose up: fallo (exit {up.returncode})")
            return EXIT_MISMATCH
        self._lab_running = True
        self._recorder.emit("  docker compose up: ok")
        seed = await self._options.run_command(
            (sys.executable, str(self._repo_root / SEED_SCRIPT)), self._repo_root
        )
        if seed.returncode != 0:
            self._recorder.emit(f"  seed de paquetes cebo: fallo (exit {seed.returncode})")
            return EXIT_MISMATCH
        self._recorder.emit("  seed de paquetes cebo: ok")
        return EXIT_OK

    async def _run_step(self, client: httpx.AsyncClient, step: DemoStep) -> bool:
        """Corre un paso: instalaciones reales y consultas al proxy."""
        self._recorder.emit()
        self._recorder.emit(step.title)
        ok = True
        for install in step.installs:
            ok = await self._run_install(install) and ok
        for check in step.checks:
            ok = await self._run_check(client, check) and ok
        return ok

    async def _run_install(self, install: InstallCase) -> bool:
        """Instala de verdad el spec y compara el resultado con lo esperado."""
        tool = self._tool_for(install.manager)
        if tool is None:
            self._recorder.emit(
                f"  install {install.manager} {install.spec}: SKIPPED "
                f"({install.manager} no esta en PATH)"
            )
            if self._options.require_tools:
                print(f"demo: --require-tools y falta {install.manager} en PATH", file=sys.stderr)
                return False
            return True
        with tempfile.TemporaryDirectory(prefix="supply-shield-demo-") as raw:
            project = Path(raw)
            result = await (
                _run_npm_install(install, project, self._options)
                if install.manager == "npm"
                else _run_uv_install(install, project, self._options)
            )
            output = result.output.lower()
            if result.returncode == 0:
                outcome = "allow"
            elif _has_block_signal(install.manager, output):
                outcome = "block"
            else:
                outcome = "failed"
            return self._report_install(install, project, outcome)

    def _tool_for(self, manager: str) -> str | None:
        """Ruta de la herramienta del gestor, o None si no esta instalada."""
        return self._options.npm if manager == "npm" else self._options.uv

    def _report_install(self, install: InstallCase, project: Path, outcome: str) -> bool:
        """Escribe el resultado de la instalacion y lo compara con lo esperado."""
        label = f"  install {install.manager} {install.spec}"
        if outcome != install.expect:
            self._recorder.emit(f"{label}: {outcome} (se esperaba {install.expect})")
            return False
        if outcome == "block":
            self._recorder.emit(f"{label}: bloqueado por el proxy")
            return True
        version = _installed_version(project, install)
        if version is None:
            self._recorder.emit(f"{label}: no quedo nada instalado")
            return False
        if install.expect_version is not None and version != install.expect_version:
            self._recorder.emit(
                f"{label}: instalo {version} (se esperaba {install.expect_version})"
            )
            return False
        self._recorder.emit(f"{label}: instalo {version}")
        return True

    async def _run_check(self, client: httpx.AsyncClient, check: CheckCase) -> bool:
        """Consulta el proxy y compara la respuesta con lo esperado."""
        response = await client.get(check.path)
        decision = response.headers.get(DECISION_HEADER)
        rule = _rule_from_body(response.text)
        outcome = _outcome(response.status_code, decision)
        self._recorder.emit(f"  request: GET {check.path}")
        self._recorder.emit(f"  status: {response.status_code}")
        self._recorder.emit(f"  decision: {decision or 'none'}")
        if rule is not None:
            self._recorder.emit(f"  rule: {rule}")
        reason = _mismatch_reason(check, outcome, rule)
        if reason is None:
            self._recorder.emit(f"  RESULT: {OUTCOME_LABELS[outcome]}")
            return True
        self._recorder.emit(f"  RESULT: MISMATCH ({reason})")
        return False

    async def _scan_lockfile(self, client: httpx.AsyncClient) -> bool:
        """Genera el SBOM del lockfile de la demo y lo resume."""
        self._recorder.emit()
        self._recorder.emit("STEP 5 - SBOM del lockfile de la demo")
        body = (self._repo_root / DEMO_LOCKFILE).read_bytes()
        response = await client.post(
            "/api/v1/scan",
            params={"filename": "package-lock.json"},
            content=body,
            headers={"Content-Type": "application/octet-stream"},
        )
        self._recorder.emit(
            f"  request: POST /api/v1/scan?filename=package-lock.json ({len(body)} bytes)"
        )
        self._recorder.emit(f"  status: {response.status_code}")
        if response.status_code != httpx.codes.OK:
            return False
        scan = LockfileScan.model_validate(response.json())
        components = scan.sbom.get("components")
        bom_format = scan.sbom.get("bomFormat")
        spec_version = scan.sbom.get("specVersion")
        count = len(components) if isinstance(components, list) else 0
        self._recorder.emit(f"  bomFormat: {bom_format}")
        self._recorder.emit(f"  specVersion: {spec_version}")
        self._recorder.emit(f"  components: {count}")
        self._recorder.emit(f"  blocked: {scan.blocked}")
        for result in scan.results:
            self._recorder.emit(
                f"  {result.package.name}@{result.package.version}: {result.decision.action}"
            )
        return isinstance(bom_format, str) and isinstance(spec_version, str) and count > 0

    async def _show_metrics(self, client: httpx.AsyncClient) -> bool:
        """Muestra solo las metricas de decisiones, rechazos y hallazgos."""
        self._recorder.emit()
        self._recorder.emit("STEP 6 - Metricas de Prometheus")
        response = await client.get("/metrics")
        self._recorder.emit("  request: GET /metrics")
        self._recorder.emit(f"  status: {response.status_code}")
        if response.status_code != httpx.codes.OK:
            return False
        shown = [line for line in response.text.splitlines() if line.startswith(METRIC_PREFIXES)]
        self._recorder.emit(f"  metricas de decisiones: {len(shown)}")
        for line in shown:
            self._recorder.emit(line)
        return bool(shown)


async def run_demo(options: DemoOptions) -> int:
    """Ejecuta la demo completa y devuelve su codigo de salida."""
    if not _is_loopback(options.proxy_url):
        print(
            f"demo: {options.proxy_url!r} no es local; la demo solo habla con el "
            "laboratorio en 127.0.0.1",
            file=sys.stderr,
        )
        return EXIT_MISMATCH
    recorder = Recorder()
    demo = Demo(options, recorder)
    recorder.emit("Supply-Shield - demo final (T-1)")
    recorder.emit(f"proxy: {options.proxy_url} - token: {mask_token(options.lab_token)}")
    recorder.emit(f"salida: {options.output_dir}/transcript.txt y transcript.jsonl")
    try:
        code = await demo.run()
    finally:
        await demo.stop_lab()
    secret_line = recorder.secret_position(options.lab_token)
    if secret_line is not None:
        print(
            f"demo: la linea {secret_line} de la transcripcion filtraria el token del "
            "laboratorio; no se escribe nada",
            file=sys.stderr,
        )
        return EXIT_MISMATCH
    recorder.write(options.output_dir)
    return code


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Lee los argumentos de la linea de comandos."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument(
        "--keep", action="store_true", help="keep the lab stack running when the demo ends"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(".demo"),
        help="directory for transcript.txt and transcript.jsonl",
    )
    parser.add_argument(
        "--require-tools",
        action="store_true",
        help="fail instead of skipping an install whose tool is missing",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada: resuelve las herramientas y ejecuta la demo."""
    args = _parse_args(argv)
    options = DemoOptions(
        keep=bool(args.keep),
        output_dir=Path(args.output_dir),
        require_tools=bool(args.require_tools),
        lab_token=os.environ.get(TOKEN_ENV_VAR, DEFAULT_LAB_TOKEN),
        docker=shutil.which("docker"),
        npm=shutil.which("npm"),
        uv=shutil.which("uv"),
    )
    return asyncio.run(run_demo(options))


if __name__ == "__main__":
    raise SystemExit(main())
