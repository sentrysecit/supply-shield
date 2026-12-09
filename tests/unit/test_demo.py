"""Pruebas de la demo final: runner simulado y transporte mock, sin Docker ni red."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

import demo
from demo import CommandOutcome, DemoOptions, run_demo

DOCKER = "/usr/bin/docker"
NPM = "/usr/bin/npm"
UV = "/usr/bin/uv"
BLOCKED_NPM_SPECS = ("lodahs@1.0.0", "e2e-vuln-bait@1.0.0", "e2e-cooldown-bait@2.0.0")
INSTALLED_NPM = {"e2e-clean-pkg@1.0.0": "1.0.0", "e2e-cooldown-bait": "1.0.0"}
BLOCKED_UV_SPECS = ("reqeusts==1.0.0", "e2e-vuln-bait==1.0.0")
INSTALLED_UV = {"e2e-clean-pkg==1.0.0": "1.0.0"}
SCAN_PAYLOAD = {
    "sbom": {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "demo-app"}, {"name": "lodash"}, {"name": "express"}],
    },
    "results": [
        {
            "package": {
                "ecosystem": "npm",
                "name": "lodash",
                "registry_name": "lodash",
                "version": "4.17.21",
            },
            "decision": {"action": "warn", "reasons": [], "findings": []},
        },
        {
            "package": {
                "ecosystem": "npm",
                "name": "express",
                "registry_name": "express",
                "version": "4.18.2",
            },
            "decision": {"action": "allow", "reasons": [], "findings": []},
        },
    ],
    "blocked": False,
    "stored": False,
}
METRICS_BODY = (
    "# HELP supply_shield_decisions decisiones servidas\n"
    'supply_shield_decisions{action="allow"} 3.0\n'
    'supply_shield_findings{mode="block",rule="typosquatting"} 2.0\n'
    'supply_shield_rejected_requests{reason="invalid_name"} 1.0\n'
    "supply_shield_cache_lookups 4.0\n"
    "python_gc_objects_collected_total 99.0\n"
)


def _ok() -> CommandOutcome:
    """Comando terminado bien, con salida que la demo nunca debe registrar."""
    return CommandOutcome(returncode=0, output="COMPOSE-UP-STDOUT-MARKER")


def _failed(output: str) -> CommandOutcome:
    """Comando terminado con el error de un gestor bloqueado por el proxy."""
    return CommandOutcome(returncode=1, output=output)


def _blocked(rule: str) -> CommandOutcome:
    """Salida tipica de npm o pip cuando el proxy responde 403."""
    message = f"npm ERR! code E403\nnpm ERR! 403 Forbidden - GET http://127.0.0.1:8000\n{rule}"
    return _failed(message)


def _npm_package_name(spec: str) -> str:
    """Nombre de paquete de un spec npm, con o sin version."""
    if spec.startswith("@"):
        return spec.rsplit("@", 1)[0]
    return spec.split("@", 1)[0]


class FakeRunner:
    """Simula docker compose, la siembra de cebos y los gestores de paquetes."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    async def __call__(self, command: Sequence[str], cwd: Path) -> CommandOutcome:
        args = tuple(command)
        self.commands.append(args)
        if any(arg.endswith("seed_baits.py") for arg in args):
            return _ok()
        head = Path(args[0]).name
        if head == "docker":
            return _ok()
        if head == "npm":
            return self._npm(args, Path(cwd))
        if head == "uv":
            return self._uv(args, Path(cwd))
        return _ok()

    def _npm(self, args: tuple[str, ...], project: Path) -> CommandOutcome:
        spec = args[-1]
        if spec in BLOCKED_NPM_SPECS:
            return _blocked("blocked by supply-shield")
        version = INSTALLED_NPM.get(spec)
        if version is None:
            return _failed("npm ERR! unexpected spec")
        package = _npm_package_name(spec)
        manifest = project / "node_modules" / Path(*package.split("/")) / "package.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps({"name": package, "version": version}), encoding="utf-8")
        return _ok()

    def _uv(self, args: tuple[str, ...], project: Path) -> CommandOutcome:
        if args[1] == "venv":
            (project / ".venv" / "bin").mkdir(parents=True, exist_ok=True)
            return _ok()
        spec = args[-1]
        if spec in BLOCKED_UV_SPECS:
            return _failed("ERROR: 403 Client Error: blocked by supply-shield")
        version = INSTALLED_UV.get(spec)
        if version is None:
            return _failed("ERROR: unexpected spec")
        module = spec.split("==", 1)[0].replace("-", "_")
        target = project / ".venv" / "lib" / "python3.13" / "site-packages" / module
        target.mkdir(parents=True, exist_ok=True)
        (target / "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
        return _ok()


def _reply(status: int, decision: str | None, body: str) -> httpx.Response:
    """Respuesta del proxy con la cabecera de decision cuando la hay."""
    headers = {} if decision is None else {demo.DECISION_HEADER: decision}
    return httpx.Response(status, headers=headers, text=body)


def _block_body(rule: str) -> str:
    """Cuerpo del 403 del proxy, con la linea de regla que la demo analiza."""
    return f"Supply-Shield bloqueo el paquete.\nRegla: {rule}\nMotivo: politica\n"


def _routes() -> dict[tuple[str, str], httpx.Response]:
    """Respuestas del laboratorio para los ocho casos y los dos pasos finales."""
    return {
        ("GET", "/npm/e2e-clean-pkg"): _reply(200, "allow", "{}"),
        ("GET", "/pypi/simple/e2e-clean-pkg/"): _reply(200, "warn", "<html>ok</html>"),
        ("GET", "/npm/lodahs/-/lodahs-1.0.0.tgz"): _reply(
            403, "block", _block_body("typosquatting")
        ),
        ("GET", "/pypi/packages/reqeusts-1.0.0-py3-none-any.whl"): _reply(
            403, "block", _block_body("typosquatting")
        ),
        ("GET", "/npm/e2e-vuln-bait/-/e2e-vuln-bait-1.0.0.tgz"): _reply(
            403, "block", _block_body("vulnerability")
        ),
        ("GET", "/pypi/packages/e2e_vuln_bait-1.0.0-py3-none-any.whl"): _reply(
            403, "block", _block_body("vulnerability")
        ),
        ("GET", "/npm/e2e-cooldown-bait/-/e2e-cooldown-bait-2.0.0.tgz"): _reply(
            403, "block", _block_body("cooldown")
        ),
        ("GET", "/npm/e2e-cooldown-bait/-/e2e-cooldown-bait-1.0.0.tgz"): _reply(
            200, "allow", "tarball-bytes"
        ),
        ("POST", "/api/v1/scan"): httpx.Response(200, json=SCAN_PAYLOAD),
        ("GET", "/metrics"): httpx.Response(200, text=METRICS_BODY),
    }


def _transport(routes: dict[tuple[str, str], httpx.Response]) -> httpx.MockTransport:
    """Transporte mock que responde 404 a cualquier peticion no prevista."""

    def handler(request: httpx.Request) -> httpx.Response:
        response = routes.get((request.method, request.url.path))
        if response is None:
            unexpected = f"unexpected request {request.method} {request.url.path}"
            return httpx.Response(404, text=unexpected)
        return response

    return httpx.MockTransport(handler)


def _base_options(
    tmp_path: Path, runner: FakeRunner, transport: httpx.MockTransport
) -> DemoOptions:
    """Opciones de la demo con herramientas presentes y salida en tmp_path."""
    return DemoOptions(
        output_dir=tmp_path / ".demo",
        docker=DOCKER,
        npm=NPM,
        uv=UV,
        run_command=runner,
        transport=transport,
    )


def _transcript(tmp_path: Path) -> str:
    """Texto de la transcripcion escrita por la demo."""
    return (tmp_path / ".demo" / "transcript.txt").read_text(encoding="utf-8")


async def test_all_steps_pass_and_the_transcript_shows_every_result(tmp_path: Path) -> None:
    runner = FakeRunner()
    code = await run_demo(_base_options(tmp_path, runner, _transport(_routes())))

    assert code == 0
    transcript = _transcript(tmp_path)
    assert transcript.count("RESULT: BLOCKED") == 5
    assert transcript.count("RESULT: ALLOWED") == 3
    assert transcript.count("RESULT: MISMATCH") == 0
    assert "install npm e2e-clean-pkg@1.0.0: instalo 1.0.0" in transcript
    assert "install uv e2e-clean-pkg==1.0.0: instalo 1.0.0" in transcript
    assert "install npm e2e-cooldown-bait: instalo 1.0.0" in transcript
    assert "install npm lodahs@1.0.0: bloqueado por el proxy" in transcript
    assert "rule: typosquatting" in transcript
    assert "rule: cooldown" in transcript
    assert "bomFormat: CycloneDX" in transcript
    assert "specVersion: 1.6" in transcript
    assert "components: 3" in transcript
    assert "lodash@4.17.21: warn" in transcript
    assert "express@4.18.2: allow" in transcript
    assert 'supply_shield_decisions{action="allow"} 3.0' in transcript
    assert 'supply_shield_findings{mode="block",rule="typosquatting"} 2.0' in transcript
    assert 'supply_shield_rejected_requests{reason="invalid_name"} 1.0' in transcript
    assert "supply_shield_cache_lookups" not in transcript
    assert "python_gc_objects_collected_total" not in transcript


async def test_the_transcript_jsonl_follows_the_renderer_schema(tmp_path: Path) -> None:
    runner = FakeRunner()
    await run_demo(_base_options(tmp_path, runner, _transport(_routes())))

    raw = (tmp_path / ".demo" / "transcript.jsonl").read_text(encoding="utf-8")
    records = [json.loads(line) for line in raw.splitlines()]
    assert records
    previous = -1.0
    for record in records:
        assert set(record) == {"t", "line"}
        moment = record["t"]
        assert isinstance(moment, float)
        assert math.isfinite(moment)
        assert moment >= previous
        previous = moment
        assert isinstance(record["line"], str)


async def test_a_step_that_should_be_blocked_but_is_allowed_exits_one(tmp_path: Path) -> None:
    routes = _routes()
    routes[("GET", "/npm/lodahs/-/lodahs-1.0.0.tgz")] = _reply(200, "allow", "{}")
    runner = FakeRunner()

    code = await run_demo(_base_options(tmp_path, runner, _transport(routes)))

    assert code == 1
    transcript = _transcript(tmp_path)
    assert "RESULT: MISMATCH (se esperaba block)" in transcript
    assert "bomFormat" not in transcript


async def test_missing_docker_exits_two_and_runs_nothing(tmp_path: Path) -> None:
    runner = FakeRunner()

    code = await run_demo(
        replace(_base_options(tmp_path, runner, _transport(_routes())), docker=None)
    )

    assert code == 2
    assert runner.commands == []
    transcript = _transcript(tmp_path)
    assert "docker: no esta en PATH" in transcript


async def test_the_lab_token_is_printed_masked_and_never_leaks(tmp_path: Path) -> None:
    runner = FakeRunner()
    await run_demo(_base_options(tmp_path, runner, _transport(_routes())))

    transcript = _transcript(tmp_path)
    assert demo.DEFAULT_LAB_TOKEN not in transcript
    assert "Bearer " not in transcript
    assert "token: ***" in transcript
    assert "token: ss_***" not in transcript


async def test_a_response_that_echoes_the_token_fails_the_run_without_writing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    routes = _routes()
    routes[("GET", "/npm/lodahs/-/lodahs-1.0.0.tgz")] = _reply(
        403, "block", _block_body(f"typosquatting {demo.DEFAULT_LAB_TOKEN}")
    )
    runner = FakeRunner()

    code = await run_demo(_base_options(tmp_path, runner, _transport(routes)))

    assert code == 1
    assert not (tmp_path / ".demo" / "transcript.txt").exists()
    assert not (tmp_path / ".demo" / "transcript.jsonl").exists()
    error = capsys.readouterr().err
    assert "la transcripcion filtraria el token" in error
    assert "la linea" not in error
    assert demo.DEFAULT_LAB_TOKEN not in error


async def test_require_tools_fails_when_a_manager_is_missing(tmp_path: Path) -> None:
    runner = FakeRunner()

    code = await run_demo(
        replace(
            _base_options(tmp_path, runner, _transport(_routes())), npm=None, require_tools=True
        )
    )

    assert code == 1
    assert "install npm e2e-clean-pkg@1.0.0: SKIPPED" in _transcript(tmp_path)


async def test_a_missing_manager_only_skips_its_installs(tmp_path: Path) -> None:
    runner = FakeRunner()

    code = await run_demo(replace(_base_options(tmp_path, runner, _transport(_routes())), npm=None))

    assert code == 0
    transcript = _transcript(tmp_path)
    assert "install npm e2e-clean-pkg@1.0.0: SKIPPED (npm no esta en PATH)" in transcript
    assert "install uv e2e-clean-pkg==1.0.0: instalo 1.0.0" in transcript
    assert not any(args[0] == NPM for args in runner.commands)


async def test_only_the_demo_lines_are_recorded(tmp_path: Path) -> None:
    runner = FakeRunner()
    await run_demo(_base_options(tmp_path, runner, _transport(_routes())))

    transcript = _transcript(tmp_path)
    assert "COMPOSE-UP-STDOUT-MARKER" not in transcript
    assert "npm ERR!" not in transcript
    assert "docker compose -f" not in transcript
    assert "seed_baits.py" not in transcript
    assert "_authToken" not in transcript
    assert transcript.splitlines()[0] == "Supply-Shield - demo final (T-1)"


async def test_keep_leaves_the_lab_running(tmp_path: Path) -> None:
    runner = FakeRunner()
    code = await run_demo(
        replace(_base_options(tmp_path, runner, _transport(_routes())), keep=True)
    )

    assert code == 0
    assert not any("down" in args for args in runner.commands)
    assert "docker compose down: omitido (--keep)" in _transcript(tmp_path)


async def test_a_non_local_proxy_url_is_refused(tmp_path: Path) -> None:
    runner = FakeRunner()
    code = await run_demo(
        replace(
            _base_options(tmp_path, runner, _transport(_routes())),
            proxy_url="https://registry.npmjs.org",
        )
    )

    assert code == 1
    assert runner.commands == []
    assert not (tmp_path / ".demo" / "transcript.txt").exists()


@pytest.mark.parametrize(
    "routes_patch",
    [
        {("POST", "/api/v1/scan"): httpx.Response(500, text="boom")},
        {("GET", "/metrics"): httpx.Response(503, text="unavailable")},
        {("GET", "/npm/e2e-clean-pkg"): httpx.Response(404, text="missing")},
    ],
)
async def test_a_failing_final_step_exits_one(
    tmp_path: Path, routes_patch: dict[tuple[str, str], httpx.Response]
) -> None:
    routes = _routes()
    routes.update(routes_patch)
    runner = FakeRunner()

    code = await run_demo(_base_options(tmp_path, runner, _transport(routes)))

    assert code == 1
