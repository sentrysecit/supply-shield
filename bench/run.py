"""Ejecuta la matriz del bench de latencia y regenera ``docs/results/latencia.md`` (RF-4/5/6).

Antes de medir comprueba el stack (``proxy_base_url``, rate limit efectivo, TTL de la
caché) y hace un preflight de cada paquete por el proxy. Para cada corrida prepara el
estado de caché, lanza Locust en un subproceso y revisa que el token no se haya filtrado.

Uso (el token va solo por el entorno, nunca en la línea de comandos):
    LOCUST_PROJECT_TOKEN=... uv run python bench/run.py [--users 1,5,10,25] [--duration 60]
        [--repeat 3] [--output-dir DIR] [--target http://localhost:8000] [--skip-direct]
"""

import argparse
import hashlib
import json
import os
import subprocess  # nosec B404 - comandos fijos en lista, sin shell
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import structlog

import environment
import report
from report import Cache, RunKey, Target
from scenarios import (
    DIRECT_BASE,
    ECOSYSTEMS,
    Ecosystem,
    Package,
    install,
    load_lockfile,
    metadata_url,
    request_headers,
)

ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = ROOT / "bench"
LOCUSTFILE = BENCH_DIR / "locustfile.py"
LOCKFILE = BENCH_DIR / "packages.json"
DEFAULT_OUTPUT_DIR = ROOT / "docs" / "results" / "latencia"
RESULTS_MD = ROOT / "docs" / "results" / "latencia.md"
DEFAULT_TARGET = "http://localhost:8000"
COMPOSE: tuple[str, ...] = (
    "docker",
    "compose",
    "-f",
    str(ROOT / "docker-compose.yml"),
    "-f",
    str(BENCH_DIR / "compose.override.yml"),
)
TOKEN_ENV = "LOCUST_PROJECT_TOKEN"  # noqa: S105  # nosec B105 - nombre de la variable, no el token
BENCH_RATE_LIMIT = 1_000_000  # El de bench/compose.override.yml.
MAX_USERS = 25  # RNF-2: uso responsable de los registros públicos.
MAX_DURATION_SECONDS = 600
MAX_REPEAT = 10
WARMUP_BUDGET_SECONDS = 60  # Una instalación npm caliente por el proxy tarda ~35 s.
# Al acabar --run-time, la instalación en curso termina en vez de cortarse: una fría
# por el proxy tarda ~50 s y sin esto la fila --one-shot quedaría con n=0.
STOP_TIMEOUT_SECONDS = 180
READY_TIMEOUT_SECONDS = 120.0
CLIENT_TIMEOUT_SECONDS = 300.0  # El fetch-timeout por defecto de npm.
DOCKER_TIMEOUT_SECONDS = 120.0
USER_CLASSES: dict[Ecosystem, str] = {"npm": "NpmInstallUser", "pypi": "PypiInstallUser"}
# Sonda de readiness: fuera del lockfile para no calentar la caché que se va a medir.
PROBE = Package("npm", "is-number", "7.0.0")

SETTINGS_SCRIPT = (
    "import json; from supply_shield.config import get_settings; s = get_settings(); "
    "print(json.dumps({'artifacts_dir': s.artifacts_dir, 'proxy_base_url': s.proxy_base_url, "
    "'cache_metadata_ttl_seconds': s.cache_metadata_ttl_seconds, "
    "'cache_decisions_ttl_seconds': s.cache_decisions_ttl_seconds, "
    "'rate_limit_per_minute': s.rate_limit_per_minute, "
    "'cache_max_entries': s.cache_max_entries}))"
)
CLEAR_SCRIPT = (
    "import shutil, sys, pathlib; p = pathlib.Path(sys.argv[1]); "
    "[shutil.rmtree(c) if c.is_dir() else c.unlink() for c in (p.iterdir() if p.exists() else [])]"
)
COUNT_SCRIPT = (
    "import sys, pathlib; p = pathlib.Path(sys.argv[1]); "
    "print(sum(1 for _ in p.rglob('*')) if p.exists() else 0)"
)

log = structlog.get_logger(__name__)

Execute = Callable[[Sequence[str], Mapping[str, str] | None, float], str]


@dataclass(frozen=True)
class Run:
    """Una corrida de Locust: combinación de la matriz y número de repetición."""

    ecosystem: Ecosystem
    target: Target
    cache: Cache
    users: int
    repeat: int

    @property
    def prefix(self) -> str:
        """Prefijo único de sus CSV."""
        return f"{self.ecosystem}_{self.target}_{self.cache}_u{self.users}_r{self.repeat}"

    @property
    def key(self) -> RunKey:
        """Fila del informe a la que pertenece."""
        return RunKey(self.ecosystem, self.target, self.cache, self.users)


@dataclass(frozen=True)
class ContainerSettings:
    """Ajustes efectivos dentro del contenedor ``app`` (no los que se esperaban)."""

    artifacts_dir: str
    proxy_base_url: str
    metadata_ttl: int
    decisions_ttl: int
    rate_limit: int
    cache_max_entries: int = 1024  # El valor de fábrica de ``Settings``.


def run_command(args: Sequence[str], env: Mapping[str, str] | None, timeout: float) -> str:
    """Ejecuta un comando en lista, sin shell. Registra ``argv``, nunca el entorno."""
    argv = list(args)
    log.info("command_started", argv=argv)
    try:
        completed = subprocess.run(  # noqa: S603  # nosec B603 - lista fija, sin shell
            argv,
            env=dict(env) if env is not None else None,
            capture_output=True,
            text=True,
            check=True,
            timeout=timeout,
        )
    except subprocess.CalledProcessError as error:
        log.error("command_failed", argv=argv, returncode=error.returncode)
        raise
    return completed.stdout.strip()


# --- CLI ---


def _users(value: str) -> tuple[int, ...]:
    try:
        users = tuple(int(part) for part in value.split(","))
    except ValueError as error:
        msg = f"expected comma-separated integers, got {value!r}"
        raise argparse.ArgumentTypeError(msg) from error
    if len(set(users)) != len(users) or not all(1 <= count <= MAX_USERS for count in users):
        msg = f"users must be distinct values between 1 and {MAX_USERS}"
        raise argparse.ArgumentTypeError(msg)
    return users


def _bounded(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as error:
            msg = f"expected an integer, got {value!r}"
            raise argparse.ArgumentTypeError(msg) from error
        if not low <= number <= high:
            msg = f"must be between {low} and {high}"
            raise argparse.ArgumentTypeError(msg)
        return number

    return parse


def _target(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        msg = f"expected an http(s) URL, got {value!r}"
        raise argparse.ArgumentTypeError(msg)
    return value.rstrip("/")


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Lee y valida la línea de comandos antes de tocar Docker."""
    parser = argparse.ArgumentParser(description="Mide la latencia del proxy frente a direct.")
    parser.add_argument("--users", type=_users, default=(1, 5, 10, 25))
    parser.add_argument("--duration", type=_bounded(1, MAX_DURATION_SECONDS), default=60)
    parser.add_argument("--repeat", type=_bounded(1, MAX_REPEAT), default=3)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--target", type=_target, default=DEFAULT_TARGET)
    parser.add_argument("--skip-direct", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output in {ROOT, ROOT / "docs", Path(output.anchor)}:
        parser.error(f"--output-dir {output} would mix the CSV with other files")
    args.output_dir = output
    return args


# --- Matriz y comandos ---


def build_matrix(users: Sequence[int], repeat: int, *, skip_direct: bool) -> list[Run]:
    """Repetición → usuarios → ecosistema → direct, fría, caliente (direct y proxy intercalados)."""
    kinds: list[tuple[Target, Cache]] = [("proxy", "cold"), ("proxy", "warm")]
    if not skip_direct:
        kinds.insert(0, ("direct", "none"))
    return [
        Run(ecosystem, target, cache, count, index)
        for index in range(1, repeat + 1)
        for count in users
        for ecosystem in ECOSYSTEMS
        for target, cache in kinds
    ]


def locust_command(run: Run, duration: int, output_dir: Path, target: str) -> list[str]:
    """Comando de Locust para una corrida; el token nunca va aquí (va en el entorno)."""
    host = target if run.target == "proxy" else DIRECT_BASE[run.ecosystem]
    command = [
        sys.executable,
        "-m",
        "locust",
        "-f",
        str(LOCUSTFILE),
        "--headless",
        "--only-summary",
        # Los fallos se cuentan en el informe; Locust no debe cortar la matriz.
        "--exit-code-on-error",
        "0",
        "--csv",
        str(output_dir / run.prefix),
        "--run-time",
        f"{duration}s",
        "--stop-timeout",
        f"{STOP_TIMEOUT_SECONDS}s",
        "-u",
        str(run.users),
        "-r",
        str(run.users),
        "-H",
        host,
        "--target",
        run.target,
    ]
    if run.cache == "cold":
        command.append("--one-shot")
    return [*command, USER_CLASSES[run.ecosystem]]


def locust_env(run: Run, base_env: Mapping[str, str]) -> dict[str, str]:
    """Entorno del subproceso: el token solo llega a las corridas contra el proxy."""
    env = dict(base_env)
    if run.target != "proxy":
        env.pop(TOKEN_ENV, None)
    return env


# --- Estado del stack ---


def read_container_settings(execute: Execute) -> ContainerSettings:
    """Ajustes efectivos de la app, leídos dentro del contenedor."""
    raw = json.loads(
        execute([*COMPOSE, "exec", "-T", "app", "python", "-c", SETTINGS_SCRIPT], None, 60)
    )
    return ContainerSettings(
        artifacts_dir=str(raw["artifacts_dir"]),
        proxy_base_url=str(raw["proxy_base_url"]),
        metadata_ttl=int(raw["cache_metadata_ttl_seconds"]),
        decisions_ttl=int(raw["cache_decisions_ttl_seconds"]),
        rate_limit=int(raw["rate_limit_per_minute"]),
        cache_max_entries=int(raw["cache_max_entries"]),
    )


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme, parts.netloc


def check_proxy_base(settings: ContainerSettings, target: str) -> None:
    """H6: las URL de artefacto salen de ``proxy_base_url``; debe ser el host que se mide."""
    if _origin(settings.proxy_base_url) != _origin(target):
        msg = (
            f"proxy_base_url del contenedor ({settings.proxy_base_url}) no coincide con "
            f"--target ({target})"
        )
        raise ValueError(msg)


def check_rate_limit(settings: ContainerSettings) -> None:
    """H3: el override de compose tiene que estar aplicado de verdad."""
    if settings.rate_limit != BENCH_RATE_LIMIT:
        msg = (
            f"rate limit efectivo {settings.rate_limit}, se esperaba {BENCH_RATE_LIMIT}: "
            "levanta el stack con bench/compose.override.yml"
        )
        raise RuntimeError(msg)


def check_ttl(settings: ContainerSettings, duration: int) -> None:
    """H5: la caché caliente no puede caducar durante la medición."""
    ttl = min(settings.metadata_ttl, settings.decisions_ttl)
    if WARMUP_BUDGET_SECONDS + duration + STOP_TIMEOUT_SECONDS > ttl:
        msg = (
            f"calentamiento ({WARMUP_BUDGET_SECONDS} s) + duración ({duration} s) + stop-timeout "
            f"({STOP_TIMEOUT_SECONDS} s) supera el TTL de la caché ({ttl} s): la caché "
            "caducaría a mitad de la corrida"
        )
        raise ValueError(msg)


def check_warmup(settings: ContainerSettings, elapsed: float, duration: int) -> None:
    """H5 con el calentamiento real: la caché caliente no puede caducar durante la medición."""
    ttl = min(settings.metadata_ttl, settings.decisions_ttl)
    # La caché se vació justo antes del calentamiento: ninguna entrada es más vieja que él.
    if elapsed + duration + STOP_TIMEOUT_SECONDS > ttl:
        msg = (
            f"el calentamiento tardó {elapsed:.0f} s y con la duración ({duration} s) y el "
            f"stop-timeout ({STOP_TIMEOUT_SECONDS} s) supera el TTL de la caché ({ttl} s)"
        )
        raise RuntimeError(msg)


def prepare_cold(
    execute: Execute, settings: ContainerSettings, wait_ready: Callable[[], None]
) -> None:
    """Vacía Redis y ``artifacts_dir``, recrea ``app`` (vacía la caché en memoria) y espera."""
    execute([*COMPOSE, "exec", "-T", "redis", "redis-cli", "FLUSHDB"], None, 60)
    execute(
        [*COMPOSE, "exec", "-T", "app", "python", "-c", CLEAR_SCRIPT, settings.artifacts_dir],
        None,
        60,
    )
    # `up --force-recreate` relee los archivos de compose; `restart` no (H3).
    execute([*COMPOSE, "up", "-d", "--no-deps", "--force-recreate", "app"], None, 300)
    wait_ready()


def verify_cold(execute: Execute, settings: ContainerSettings) -> None:
    """Comprueba que Redis y ``artifacts_dir`` quedaron vacíos antes de medir."""
    keys = execute([*COMPOSE, "exec", "-T", "redis", "redis-cli", "DBSIZE"], None, 60)
    files = execute(
        [*COMPOSE, "exec", "-T", "app", "python", "-c", COUNT_SCRIPT, settings.artifacts_dir],
        None,
        60,
    )
    if keys.strip() != "0" or files.strip() != "0":
        msg = f"la caché no quedó fría: {keys!r} claves en Redis, {files!r} artefactos"
        raise RuntimeError(msg)


def _is_ready(client: httpx.Client, execute: Execute, target: str, token: str) -> bool:
    try:
        if client.get(f"{target}/readyz").status_code != 200:  # noqa: PLR2004
            return False
        if execute([*COMPOSE, "exec", "-T", "redis", "redis-cli", "PING"], None, 30) != "PONG":
            return False
        probe = client.get(metadata_url(PROBE, target), headers=request_headers("npm", token))
    except (httpx.HTTPError, subprocess.SubprocessError):
        return False
    return probe.status_code == 200  # noqa: PLR2004


def wait_ready(  # noqa: PLR0913 - reloj y espera inyectables para las pruebas
    client: httpx.Client,
    execute: Execute,
    target: str,
    token: str,
    *,
    timeout: float = READY_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """H4: ``/readyz`` no basta; también Redis y una petición de metadata real."""
    deadline = clock() + timeout
    while clock() < deadline:
        if _is_ready(client, execute, target, token):
            return
        sleep(1)
    msg = f"el stack no está listo tras {timeout:.0f} s"
    raise RuntimeError(msg)


def preflight(
    client: httpx.Client,
    lockfile: Mapping[Ecosystem, Sequence[Package]],
    target: str,
    token: str,
) -> float:
    """Instala cada ecosistema una vez por el proxy (H11); también es el calentamiento.

    Devuelve los segundos que tardó. Un paquete bloqueado aborta antes de medir.
    """

    def fetch(url: str, _name: str, headers: dict[str, str]) -> httpx.Response:
        return client.get(url, headers=headers, follow_redirects=True)

    start = time.monotonic()
    for packages in lockfile.values():
        result = install(packages, fetch, target, token)
        if not result.ok:
            msg = f"preflight: {result.error}"
            raise RuntimeError(msg)
    return time.monotonic() - start


def assert_no_secret(paths: Iterable[Path], token: str) -> None:
    """Aborta si el token aparece en algún archivo generado (sin repetirlo en el error)."""
    for path in paths:
        if token in path.read_text(encoding="utf-8", errors="replace"):
            msg = f"el token del proyecto apareció en {path.name}; se aborta sin publicar"
            raise RuntimeError(msg)


def report_config(
    args: argparse.Namespace,
    settings: ContainerSettings,
    lockfile: Mapping[Ecosystem, Sequence[Package]],
) -> dict[str, str]:
    """Configuración de la corrida tal como se midió."""
    config = {
        "Destino proxy": args.target,
        "Duración por corrida": f"{args.duration} s",
        "Usuarios": ", ".join(str(count) for count in args.users),
        "Repeticiones": str(args.repeat),
        "Rate limit efectivo (peticiones/min)": str(settings.rate_limit),
        "TTL de la caché (s)": f"metadata {settings.metadata_ttl}, decisiones "
        f"{settings.decisions_ttl}",
        "Capacidad de la caché (entradas)": str(settings.cache_max_entries),
    }
    for ecosystem, packages in lockfile.items():
        config[f"Lockfile {ecosystem}"] = ", ".join(package.spec for package in packages)
    return config


def run_fingerprint(args: argparse.Namespace, settings: ContainerSettings) -> dict[str, object]:
    """Lo que hace comparables dos corridas: ``--resume`` no mezcla configuraciones."""
    return {
        "container": asdict(settings),
        "duration": args.duration,
        "target": args.target,
        "stop_timeout": STOP_TIMEOUT_SECONDS,
        "lockfile_sha256": hashlib.sha256(LOCKFILE.read_bytes()).hexdigest(),
    }


def check_resumable(output_dir: Path, config: Mapping[str, object]) -> None:
    """Rechaza reanudar sobre corridas medidas con otra configuración."""
    path = output_dir / report.MANIFEST
    if not path.is_file():
        return
    previous = json.loads(path.read_text(encoding="utf-8")).get("config")
    if previous != config:
        msg = (
            f"las corridas de {output_dir} se midieron con otra configuración ({previous}); "
            "usa otro --output-dir o quita --resume"
        )
        raise RuntimeError(msg)


def _write_manifest(
    output_dir: Path, status: str, runs: Sequence[Run], config: Mapping[str, object]
) -> None:
    entries = [
        {
            "ecosystem": run.ecosystem,
            "target": run.target,
            "cache": run.cache,
            "users": run.users,
            "repeat": run.repeat,
            "prefix": run.prefix,
        }
        for run in runs
    ]
    report.write_atomic(
        output_dir / report.MANIFEST,
        json.dumps({"status": status, "config": config, "runs": entries}, indent=2) + "\n",
    )


def measured_runs(output_dir: Path) -> set[str]:
    """Prefijos del manifiesto que ya tienen su CSV: ``--resume`` no los repite."""
    path = output_dir / report.MANIFEST
    if not path.is_file():
        return set()
    entries = json.loads(path.read_text(encoding="utf-8"))["runs"]
    return {
        str(entry["prefix"])
        for entry in entries
        if (output_dir / f"{entry['prefix']}_stats.csv").is_file()
    }


def run_bench(  # noqa: PLR0913 - dependencias explícitas para probar sin Docker
    args: argparse.Namespace,
    *,
    execute: Execute,
    client: httpx.Client,
    environ: Mapping[str, str],
    collect_environment: Callable[[], dict[str, str]],
    results_md: Path,
    now: str,
) -> None:
    """Comprueba el stack, recorre la matriz y escribe el informe."""
    token = environ[TOKEN_ENV]
    settings = read_container_settings(execute)
    check_proxy_base(settings, args.target)
    check_rate_limit(settings)
    check_ttl(settings, args.duration)
    lockfile = load_lockfile(LOCKFILE)
    preflight(client, lockfile, args.target, token)

    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    matrix = build_matrix(args.users, args.repeat, skip_direct=args.skip_direct)
    fingerprint = run_fingerprint(args, settings)
    if args.resume:
        check_resumable(output_dir, fingerprint)
    skip = measured_runs(output_dir) if args.resume else set()
    done: list[Run] = [run for run in matrix if run.prefix in skip]
    _write_manifest(output_dir, "incompleto", done, fingerprint)
    for run in matrix:
        if run.prefix in skip:
            continue
        if run.cache in {"cold", "warm"}:
            prepare_cold(execute, settings, lambda: wait_ready(client, execute, args.target, token))
            verify_cold(execute, settings)
        if run.cache == "warm":
            elapsed = preflight(
                client, {run.ecosystem: lockfile[run.ecosystem]}, args.target, token
            )
            check_warmup(settings, elapsed, args.duration)
        command = locust_command(run, args.duration, output_dir, args.target)
        execute(
            command,
            locust_env(run, environ),
            args.duration + STOP_TIMEOUT_SECONDS + DOCKER_TIMEOUT_SECONDS,
        )
        assert_no_secret(output_dir.glob(f"{run.prefix}_*"), token)
        done.append(run)
        _write_manifest(output_dir, "incompleto", done, fingerprint)
    _write_manifest(output_dir, "completo", done, fingerprint)

    config = report_config(args, settings, lockfile)
    report.generate(output_dir, results_md, collect_environment(), config, now)
    assert_no_secret([results_md, output_dir / report.SUMMARY], token)


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada de ``make bench``."""
    args = parse_args(argv)
    if not os.environ.get(TOKEN_ENV):
        log.error("missing_token", variable=TOKEN_ENV)
        return 2
    try:
        with httpx.Client(timeout=CLIENT_TIMEOUT_SECONDS) as client:
            run_bench(
                args,
                execute=run_command,
                client=client,
                environ=dict(os.environ),
                collect_environment=lambda: environment.collect(client),
                results_md=RESULTS_MD,
                now=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            )
    except KeyboardInterrupt:
        log.warning("bench_interrupted", hint="latencia.md no se regeneró")
        return 130
    except (RuntimeError, ValueError, subprocess.SubprocessError, httpx.HTTPError) as error:
        log.error("bench_failed", error=str(error))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
