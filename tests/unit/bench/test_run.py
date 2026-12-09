"""Orquestación del bench: matriz, caché fría, preflight, token y CLI (D1-5, áreas 4 y 5)."""

import argparse
import ast
import dataclasses
import json
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from structlog.testing import capture_logs

import run
import scenarios
from report import Cache, Target
from run import (
    BENCH_RATE_LIMIT,
    COMPOSE,
    ContainerSettings,
    Run,
    assert_no_secret,
    build_matrix,
    check_proxy_base,
    check_rate_limit,
    check_ttl,
    check_warmup,
    locust_command,
    locust_env,
    parse_args,
    preflight,
    prepare_cold,
    read_container_settings,
    report_config,
    run_bench,
    run_command,
    verify_cold,
    wait_ready,
)
from scenarios import Ecosystem, Package, load_lockfile, metadata_url

PROXY = "http://localhost:8000"
TOKEN = "secret-token-xyz"  # noqa: S105 - token de prueba
SETTINGS = ContainerSettings(
    artifacts_dir=".artifacts",
    proxy_base_url=PROXY,
    metadata_ttl=3600,  # Los de bench/compose.override.yml.
    decisions_ttl=3600,
    rate_limit=BENCH_RATE_LIMIT,
    cache_max_entries=200_000,
)
FACTORY_TTL = ContainerSettings(".artifacts", PROXY, 300, 300, BENCH_RATE_LIMIT)
LOCKFILE = load_lockfile(run.LOCKFILE)
FLUSH = [*COMPOSE, "exec", "-T", "redis", "redis-cli", "FLUSHDB"]
UP = [*COMPOSE, "up", "-d", "--no-deps", "--force-recreate", "app"]


class Recorder:
    """``execute`` simulado: registra cada comando y su entorno, sin Docker ni Locust."""

    def __init__(
        self,
        overrides: Mapping[str, str | BaseException] | None = None,
        settings: ContainerSettings = SETTINGS,
        on_locust: Callable[[Sequence[str]], None] | None = None,
    ) -> None:
        self.overrides = dict(overrides or {})
        self.settings = settings
        self.on_locust = on_locust
        self.calls: list[list[str]] = []
        self.envs: list[Mapping[str, str] | None] = []

    def _default(self, args: Sequence[str]) -> str:
        if run.SETTINGS_SCRIPT in args:
            return json.dumps(
                {
                    "artifacts_dir": self.settings.artifacts_dir,
                    "proxy_base_url": self.settings.proxy_base_url,
                    "cache_metadata_ttl_seconds": self.settings.metadata_ttl,
                    "cache_decisions_ttl_seconds": self.settings.decisions_ttl,
                    "rate_limit_per_minute": self.settings.rate_limit,
                    "cache_max_entries": self.settings.cache_max_entries,
                }
            )
        return {"FLUSHDB": "OK", "DBSIZE": "0", "PING": "PONG"}.get(args[-1], "0")

    def __call__(self, args: Sequence[str], env: Mapping[str, str] | None, timeout: float) -> str:
        assert timeout > 0
        self.calls.append(list(args))
        self.envs.append(env)
        for key, outcome in self.overrides.items():
            if key in args:
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
        if "locust" in args:
            if self.on_locust:
                self.on_locust(args)
            return ""
        return self._default(args)

    @property
    def locust_calls(self) -> list[list[str]]:
        return [call for call in self.calls if "locust" in call]


def _write_fake_csv(args: Sequence[str]) -> None:
    """Imita a Locust: escribe ``<prefijo>_stats.csv`` con 40 instalaciones correctas."""
    prefix = Path(args[args.index("--csv") + 1])
    ecosystem = "npm" if "NpmInstallUser" in args else "pypi"
    header = (
        "Type,Name,Request Count,Failure Count,Median Response Time,Average Response Time,"
        "Min Response Time,Max Response Time,Average Content Size,Requests/s,Failures/s,"
        "50%,66%,75%,80%,90%,95%,98%,99%,99.9%,99.99%,100%"
    )
    row = (
        f"INSTALL,install:{ecosystem},40,0,100,1,1,1,0,1,0,"
        "100,100,100,100,150,150,150,200,200,200,200"
    )
    prefix.with_name(prefix.name + "_stats.csv").write_text(f"{header}\n{row}\n", encoding="utf-8")
    prefix.with_name(prefix.name + "_failures.csv").write_text("", encoding="utf-8")


def _packument(package: Package) -> dict[str, object]:
    tarball = f"{PROXY}/npm/{package.name}/-/{package.name.split('/')[-1]}-{package.version}.tgz"
    return {"versions": {package.version: {"dist": {"tarball": tarball}}}}


def _index(package: Package) -> dict[str, object]:
    filename = f"{package.normalized_name.replace('-', '_')}-{package.version}-py3-none-any.whl"
    url = f"{PROXY}/pypi/packages/sha256/ab/aa/{filename}#sha256=ab"
    return {"files": [{"filename": filename, "url": url}]}


def _mock_proxy(router: respx.Router, blocked: str | None = None) -> None:
    """Simula el proxy para cada paquete del lockfile real (y la sonda de readiness)."""
    router.get(f"{PROXY}/readyz").mock(return_value=httpx.Response(200))
    router.get(metadata_url(run.PROBE, PROXY)).mock(return_value=httpx.Response(200, json={}))
    for package in LOCKFILE["npm"] + LOCKFILE["pypi"]:
        url = metadata_url(package, PROXY)
        if package.name == blocked:
            router.get(url).mock(return_value=httpx.Response(403, json={"detail": "blocked"}))
            continue
        body = _packument(package) if package.ecosystem == "npm" else _index(package)
        router.get(url).mock(return_value=httpx.Response(200, json=body))
    router.get(url__regex=rf"{PROXY}/(npm/.*/-/|pypi/packages/).*").mock(
        return_value=httpx.Response(
            200, content=b"bytes", headers={"Content-Type": "application/octet-stream"}
        )
    )


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client() as client:
        yield client


def _args(tmp_path: Path, *extra: str) -> argparse.Namespace:
    return parse_args(["--users", "1", "--repeat", "1", "--output-dir", str(tmp_path), *extra])


def _bench(
    tmp_path: Path, http: httpx.Client, recorder: Recorder, *extra: str
) -> tuple[Path, Path]:
    results = tmp_path / "latencia.md"
    output = tmp_path / "out"
    run_bench(
        _args(output, *extra),
        execute=recorder,
        client=http,
        environ={"PATH": "x", run.TOKEN_ENV: TOKEN},
        collect_environment=lambda: {"SO": "test"},
        results_md=results,
        now="hoy",
    )
    return output, results


# --- S30 / S31 / S32 · caché fría ---


def test_cold_preparation_order() -> None:
    recorder = Recorder()
    prepare_cold(recorder, SETTINGS, wait_ready=lambda: recorder.calls.append(["ready"]))
    assert recorder.calls[0] == FLUSH
    assert recorder.calls[1][: len(COMPOSE) + 3] == [*COMPOSE, "exec", "-T", "app"]
    assert run.CLEAR_SCRIPT in recorder.calls[1]
    assert recorder.calls[2:] == [UP, ["ready"]]


def test_cold_preparation_aborts_at_failed_step() -> None:
    recorder = Recorder({"FLUSHDB": subprocess.CalledProcessError(1, "redis-cli")})
    with pytest.raises(subprocess.CalledProcessError):
        prepare_cold(recorder, SETTINGS, wait_ready=lambda: recorder.calls.append(["ready"]))
    assert recorder.calls == [FLUSH]


def test_cold_runs_measure_one_install_per_user(tmp_path: Path) -> None:
    cold = Run("npm", "proxy", "cold", 5, 1)
    warm = Run("npm", "proxy", "warm", 5, 1)
    assert "--one-shot" in locust_command(cold, 60, tmp_path, PROXY)
    assert "--one-shot" not in locust_command(warm, 60, tmp_path, PROXY)


@pytest.mark.parametrize("cache", ["cold", "warm", "none"])
def test_locust_lets_the_install_in_progress_finish(tmp_path: Path, cache: Cache) -> None:
    """Sin --stop-timeout Locust corta la instalación en curso y una fría queda con n=0."""
    target: Target = "direct" if cache == "none" else "proxy"
    command = locust_command(Run("npm", target, cache, 5, 1), 5, tmp_path, PROXY)
    assert command[command.index("--stop-timeout") + 1] == f"{run.STOP_TIMEOUT_SECONDS}s"
    assert run.STOP_TIMEOUT_SECONDS >= 120  # una instalación fría por el proxy tarda ~50 s


@pytest.mark.parametrize(("dbsize", "files"), [("3", "0"), ("0", "2"), ("", "0")])
def test_verify_cold_rejects_leftovers(dbsize: str, files: str) -> None:
    recorder = Recorder({"DBSIZE": dbsize, run.COUNT_SCRIPT: files})
    with pytest.raises(RuntimeError, match="la caché no quedó fría"):
        verify_cold(recorder, SETTINGS)


def test_verify_cold_accepts_empty_cache() -> None:
    verify_cold(Recorder(), SETTINGS)


# --- S33 · TTL (H5) ---


def test_ttl_check_accepts_default_duration() -> None:
    check_ttl(SETTINGS, 60)


def test_client_waits_like_npm_for_a_slow_packument() -> None:
    """Medido el 2026-12-05: el packument de react tardó 68 s con la caché caducada.

    Con 60 s el preflight abortaba toda la matriz; npm espera 300 s (fetch-timeout).
    """
    assert run.CLIENT_TIMEOUT_SECONDS >= 300


def test_slow_warmup_is_fine_while_the_cache_outlives_the_run() -> None:
    """Medido el 2026-12-05: tras la fría de 25 usuarios el calentamiento tardó 97 s."""
    check_warmup(SETTINGS, 97, 60)


def test_warmup_aborts_when_the_cache_would_expire_mid_run() -> None:
    """Las instalaciones siguen hasta --stop-timeout después de la duración: también cuentan."""
    with pytest.raises(RuntimeError, match="TTL"):
        check_warmup(FACTORY_TTL, 97, 60)  # 97 + 60 + 180 > 300


def test_ttl_check_counts_the_stop_timeout() -> None:
    with pytest.raises(ValueError, match="TTL"):
        check_ttl(FACTORY_TTL, 61)  # 60 + 61 + 180 > 300


def test_warmup_budget_fits_a_measured_warm_npm_install() -> None:
    """Medido el 2026-12-05: una instalación npm caliente por el proxy tarda 33-39 s."""
    assert run.WARMUP_BUDGET_SECONDS >= 60
    check_ttl(SETTINGS, 60)


@pytest.mark.parametrize(
    ("metadata_ttl", "decisions_ttl", "duration"), [(300, 300, 280), (300, 80, 60), (60, 300, 60)]
)
def test_ttl_check_rejects_expiring_cache(
    metadata_ttl: int, decisions_ttl: int, duration: int
) -> None:
    settings = ContainerSettings(".artifacts", PROXY, metadata_ttl, decisions_ttl, BENCH_RATE_LIMIT)
    with pytest.raises(ValueError, match="TTL"):
        check_ttl(settings, duration)


# --- S34 · preflight (H11) ---


@pytest.mark.respx(assert_all_called=False)
def test_preflight_passes_when_everything_is_served(
    http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    _mock_proxy(respx_mock)
    preflight(http, LOCKFILE, PROXY, TOKEN)


@pytest.mark.respx(assert_all_called=False)
def test_preflight_names_blocked_package(http: httpx.Client, respx_mock: respx.MockRouter) -> None:
    blocked = LOCKFILE["npm"][1]
    _mock_proxy(respx_mock, blocked=blocked.name)
    with pytest.raises(RuntimeError, match=blocked.spec) as error:
        preflight(http, LOCKFILE, PROXY, TOKEN)
    assert TOKEN not in str(error.value)


@pytest.mark.respx(assert_all_called=False)
def test_blocked_package_launches_no_run(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    _mock_proxy(respx_mock, blocked=LOCKFILE["pypi"][0].name)
    recorder = Recorder(on_locust=_write_fake_csv)
    with pytest.raises(RuntimeError, match="preflight"):
        _bench(tmp_path, http, recorder)
    assert recorder.locust_calls == []


# --- S35 · proxy_base_url (H6) ---


@pytest.mark.parametrize("target", [PROXY, PROXY + "/"])
def test_proxy_base_matches_target(target: str) -> None:
    check_proxy_base(SETTINGS, target)


def test_proxy_base_mismatch_names_both_values() -> None:
    with pytest.raises(ValueError, match=r"localhost:8000.*127\.0\.0\.1:8001"):
        check_proxy_base(SETTINGS, "http://127.0.0.1:8001")


@pytest.mark.respx(assert_all_called=False)
def test_proxy_base_mismatch_aborts_before_measuring(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    settings = ContainerSettings(".artifacts", "http://proxy:9000", 300, 300, BENCH_RATE_LIMIT)
    recorder = Recorder(settings=settings, on_locust=_write_fake_csv)
    with pytest.raises(ValueError, match="proxy_base_url"):
        _bench(tmp_path, http, recorder)
    assert recorder.locust_calls == []


# --- S36 · readiness real (H4) ---


class Clock:
    """Reloj monotónico simulado: avanza 1 s en cada lectura."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 1
        return self.now


@pytest.mark.respx(assert_all_called=False)
def test_wait_ready_checks_readyz_redis_and_metadata(
    http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    _mock_proxy(respx_mock)
    recorder = Recorder()
    wait_ready(http, recorder, PROXY, TOKEN, timeout=10, clock=Clock(), sleep=lambda _s: None)
    assert [*COMPOSE, "exec", "-T", "redis", "redis-cli", "PING"] in recorder.calls
    assert respx_mock.calls.call_count == 2


@pytest.mark.respx(assert_all_called=False)
def test_wait_ready_needs_redis(http: httpx.Client, respx_mock: respx.MockRouter) -> None:
    _mock_proxy(respx_mock)
    recorder = Recorder({"PING": subprocess.CalledProcessError(1, "redis-cli")})
    with pytest.raises(RuntimeError, match="el stack no está listo"):
        wait_ready(http, recorder, PROXY, TOKEN, timeout=5, clock=Clock(), sleep=lambda _s: None)


@pytest.mark.respx(assert_all_called=False)
def test_wait_ready_times_out_when_proxy_never_answers(
    http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(f"{PROXY}/readyz").mock(side_effect=httpx.ConnectError("refused"))
    sleeps: list[float] = []
    with pytest.raises(RuntimeError, match="el stack no está listo"):
        wait_ready(http, Recorder(), PROXY, TOKEN, timeout=5, clock=Clock(), sleep=sleeps.append)
    assert 0 < len(sleeps) <= 5


@pytest.mark.respx(assert_all_called=False)
def test_wait_ready_needs_metadata(http: httpx.Client, respx_mock: respx.MockRouter) -> None:
    respx_mock.get(f"{PROXY}/readyz").mock(return_value=httpx.Response(200))
    respx_mock.get(metadata_url(run.PROBE, PROXY)).mock(return_value=httpx.Response(503))
    with pytest.raises(RuntimeError, match="el stack no está listo"):
        wait_ready(http, Recorder(), PROXY, TOKEN, timeout=5, clock=Clock(), sleep=lambda _s: None)


def test_probe_is_not_in_the_lockfile() -> None:
    assert run.PROBE not in LOCKFILE["npm"]


# --- S37 · artifacts_dir del contenedor ---


def test_container_settings_are_read_from_the_app() -> None:
    settings = ContainerSettings("/data/arts", "http://x:1", 120, 90, 7, 5000)
    assert read_container_settings(Recorder(settings=settings)) == settings


def test_cleared_directory_follows_container_setting() -> None:
    settings = ContainerSettings("/data/arts", PROXY, 300, 300, BENCH_RATE_LIMIT)
    recorder = Recorder(settings=settings)
    prepare_cold(recorder, settings, wait_ready=lambda: None)
    verify_cold(recorder, settings)
    clear, count = recorder.calls[1], recorder.calls[-1]
    assert clear[-1] == "/data/arts"
    assert count[-1] == "/data/arts"
    assert not any("/app/.artifacts" in " ".join(call) for call in recorder.calls)


# --- S38 / S39 · override del rate limit (H3) ---


def test_override_is_applied_by_recreating_not_restarting() -> None:
    recorder = Recorder()
    prepare_cold(recorder, SETTINGS, wait_ready=lambda: None)
    assert UP in recorder.calls
    assert not any("restart" in call for call in recorder.calls)
    assert COMPOSE[2:] == (
        "-f",
        str(run.ROOT / "docker-compose.yml"),
        "-f",
        str(run.ROOT / "bench" / "compose.override.yml"),
    )


def test_override_file_raises_rate_limit() -> None:
    override = yaml.safe_load((run.ROOT / "bench" / "compose.override.yml").read_text("utf-8"))
    value = override["services"]["app"]["environment"]["SUPPLY_SHIELD_RATE_LIMIT_PER_MINUTE"]
    assert int(value) == BENCH_RATE_LIMIT


def test_effective_rate_limit_must_match_override() -> None:
    check_rate_limit(SETTINGS)
    low = ContainerSettings(".artifacts", PROXY, 300, 300, 10_000)
    with pytest.raises(RuntimeError, match=rf"10000.*{BENCH_RATE_LIMIT}"):
        check_rate_limit(low)


def test_report_shows_measured_rate_limit(tmp_path: Path) -> None:
    settings = ContainerSettings(".artifacts", PROXY, 300, 300, 123_456)
    config = report_config(_args(tmp_path), settings, LOCKFILE)
    assert config["Rate limit efectivo (peticiones/min)"] == "123456"
    assert config["Capacidad de la caché (entradas)"] == str(settings.cache_max_entries)
    assert "@types/node@" in config["Lockfile npm"]


# --- S40-S43 · token ---


def test_token_only_reaches_proxy_runs_through_env() -> None:
    base = {"PATH": "x", run.TOKEN_ENV: TOKEN}
    assert locust_env(Run("npm", "proxy", "warm", 1, 1), base)[run.TOKEN_ENV] == TOKEN
    direct_env = locust_env(Run("npm", "direct", "none", 1, 1), base)
    assert run.TOKEN_ENV not in direct_env
    assert direct_env["PATH"] == "x"


def test_run_command_logs_argv_never_env(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(args: Sequence[str], **_kwargs: object) -> None:
        raise subprocess.CalledProcessError(1, list(args), output="", stderr="Traceback ...")

    monkeypatch.setattr(subprocess, "run", _fail)
    with capture_logs() as events, pytest.raises(subprocess.CalledProcessError) as error:
        run_command(["locust", "--headless"], {run.TOKEN_ENV: TOKEN}, 10)
    assert any(event.get("argv") == ["locust", "--headless"] for event in events)
    assert TOKEN not in repr(events)
    assert TOKEN not in str(error.value)


def test_run_command_uses_list_check_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def _ok(args: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        return subprocess.CompletedProcess(list(args), 0, stdout=" out \n", stderr="")

    monkeypatch.setattr(subprocess, "run", _ok)
    assert run_command(["docker", "ps"], None, 7) == "out"
    assert seen["check"] is True
    assert seen["timeout"] == 7
    assert seen.get("shell") is not True


def test_no_html_report_is_requested(tmp_path: Path) -> None:
    for item in build_matrix((1, 5), 1, skip_direct=False):
        assert "--html" not in locust_command(item, 60, tmp_path, PROXY)


def test_secret_in_any_output_aborts_without_echoing_it(tmp_path: Path) -> None:
    clean = tmp_path / "a_stats.csv"
    leaked = tmp_path / "a_failures.csv"
    clean.write_text("ok", encoding="utf-8")
    leaked.write_text(f"401 for Bearer {TOKEN}", encoding="utf-8")
    assert_no_secret([clean], TOKEN)
    with pytest.raises(RuntimeError, match=r"a_failures\.csv") as error:
        assert_no_secret([clean, leaked], TOKEN)
    assert TOKEN not in str(error.value)


@pytest.mark.respx(assert_all_called=False)
def test_bench_aborts_when_locust_leaks_the_token(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    _mock_proxy(respx_mock)

    def _leaky(args: Sequence[str]) -> None:
        _write_fake_csv(args)
        prefix = Path(args[args.index("--csv") + 1])
        prefix.with_name(prefix.name + "_failures.csv").write_text(f"Bearer {TOKEN}", "utf-8")

    with pytest.raises(RuntimeError, match="token"):
        _bench(tmp_path, http, Recorder(on_locust=_leaky), "--skip-direct")
    assert not (tmp_path / "latencia.md").exists()


# --- S44 · subprocess seguro y sin print (análisis del AST de bench/) ---


def _bench_trees() -> Iterator[tuple[str, ast.AST]]:
    for path in sorted((run.ROOT / "bench").glob("*.py")):
        yield path.name, ast.parse(path.read_text(encoding="utf-8"))


def test_bench_has_no_shell_print_or_os_system() -> None:
    for name, tree in _bench_trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                pytest.fail(f"{name}: shell=")
            if isinstance(node, ast.Attribute) and node.attr in {"system", "popen", "Popen"}:
                pytest.fail(f"{name}: {node.attr}")
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "print":
                pytest.fail(f"{name}: print")


def test_every_subprocess_run_has_check_and_timeout() -> None:
    found = 0
    for name, tree in _bench_trees():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            func = node.func
            if (
                func.attr == "run"
                and isinstance(func.value, ast.Name)
                and func.value.id == "subprocess"
            ):
                found += 1
                keywords = {keyword.arg: keyword.value for keyword in node.keywords}
                assert "timeout" in keywords, name
                check = keywords.get("check")
                assert isinstance(check, ast.Constant), name
                assert check.value is True, name
    assert found >= 2


# --- S45 · CLI ---


@pytest.mark.parametrize(
    "argv",
    [
        ["--users", "0"],
        ["--users", "-1"],
        ["--users", "1,,5"],
        ["--users", "5,5"],
        ["--users", "abc"],
        ["--users", "26"],
        ["--users", ""],
        ["--duration", "0"],
        ["--duration", "99999"],
        ["--duration", "x"],
        ["--repeat", "0"],
        ["--repeat", "11"],
        ["--output-dir", str(run.ROOT / "docs")],
        ["--output-dir", str(run.ROOT)],
        ["--output-dir", Path.cwd().anchor],
        ["--target", "ftp://proxy"],
        ["--target", "localhost:8000"],
    ],
)
def test_invalid_cli_is_rejected(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        parse_args(argv)
    assert error.value.code != 0


def test_cli_defaults() -> None:
    args = parse_args([])
    assert args.users == (1, 5, 10, 25)
    assert args.duration == 60
    assert args.repeat == 3
    assert args.output_dir == run.DEFAULT_OUTPUT_DIR
    assert args.target == PROXY
    assert args.skip_direct is False


def test_invalid_cli_never_touches_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("run_bench no debe llamarse")

    monkeypatch.setattr(run, "run_bench", _forbidden)
    monkeypatch.setenv(run.TOKEN_ENV, TOKEN)
    with pytest.raises(SystemExit):
        run.main(["--users", "0"])


def test_missing_token_stops_before_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("run_bench no debe llamarse")

    monkeypatch.setattr(run, "run_bench", _forbidden)
    monkeypatch.delenv(run.TOKEN_ENV, raising=False)
    assert run.main([]) != 0


# --- S46 / S47 · matriz y comando ---


def test_default_matrix_is_interleaved() -> None:
    matrix = build_matrix((1, 5, 10, 25), 1, skip_direct=False)
    assert len(matrix) == 24
    assert matrix[:6] == [
        Run("npm", "direct", "none", 1, 1),
        Run("npm", "proxy", "cold", 1, 1),
        Run("npm", "proxy", "warm", 1, 1),
        Run("pypi", "direct", "none", 1, 1),
        Run("pypi", "proxy", "cold", 1, 1),
        Run("pypi", "proxy", "warm", 1, 1),
    ]
    assert matrix[6] == Run("npm", "direct", "none", 5, 1)


def test_matrix_sizes() -> None:
    assert len(build_matrix((1, 5, 10, 25), 1, skip_direct=True)) == 16
    full = build_matrix((1, 5, 10, 25), 3, skip_direct=False)
    assert len(full) == 72
    assert full == build_matrix((1, 5, 10, 25), 3, skip_direct=False)
    assert len({item.prefix for item in full}) == 72


def test_locust_command_is_exact(tmp_path: Path) -> None:
    command = locust_command(Run("npm", "proxy", "warm", 5, 2), 60, tmp_path, PROXY)
    assert command == [
        sys.executable,
        "-m",
        "locust",
        "-f",
        str(run.LOCUSTFILE),
        "--headless",
        "--only-summary",
        "--exit-code-on-error",
        "0",
        "--csv",
        str(tmp_path / "npm_proxy_warm_u5_r2"),
        "--run-time",
        "60s",
        "--stop-timeout",
        "180s",
        "-u",
        "5",
        "-r",
        "5",
        "-H",
        PROXY,
        "--target",
        "proxy",
        "NpmInstallUser",
    ]


def test_direct_locust_command_targets_registry(tmp_path: Path) -> None:
    command = locust_command(Run("pypi", "direct", "none", 1, 1), 60, tmp_path, PROXY)
    assert command[command.index("-H") + 1] == scenarios.DIRECT_BASE["pypi"]
    assert PROXY not in command
    assert command[-1] == "PypiInstallUser"


# --- Corrida completa con Docker y Locust simulados ---


@pytest.mark.respx(assert_all_called=False)
def test_full_bench_writes_report(
    tmp_path: Path,
    http: httpx.Client,
    monkeypatch: pytest.MonkeyPatch,
    respx_mock: respx.MockRouter,
) -> None:
    _mock_proxy(respx_mock)
    warmups: list[str] = []
    original = run.preflight

    def _counting(
        client: httpx.Client,
        lockfile: Mapping[Ecosystem, Sequence[Package]],
        target: str,
        token: str,
    ) -> float:
        warmups.append(",".join(sorted(lockfile)))
        return original(client, lockfile, target, token)

    monkeypatch.setattr(run, "preflight", _counting)
    recorder = Recorder(on_locust=_write_fake_csv)
    output, results = _bench(tmp_path, http, recorder)

    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "completo"
    assert len(manifest["runs"]) == 6
    assert warmups == ["npm,pypi", "npm", "pypi"]
    # Cada corrida caliente parte de una caché recién vaciada: la edad de sus entradas
    # queda acotada por el calentamiento, no por lo que dejó la corrida fría anterior.
    locust_seen = 0
    for index, call in enumerate(recorder.calls):
        if "locust" in call and "warm" in Path(call[call.index("--csv") + 1]).name:
            since_last = recorder.calls[locust_seen:index]
            assert FLUSH in since_last
            assert UP in since_last
        if "locust" in call:
            locust_seen = index
    # Cada corrida fría va precedida de su preparación.
    for index, call in enumerate(recorder.calls):
        if "--one-shot" in call:
            previous = recorder.calls[:index]
            assert FLUSH in previous
    for call, env in zip(recorder.calls, recorder.envs, strict=True):
        assert TOKEN not in " ".join(call)
        if "locust" in call and "direct" in call:
            assert env is not None
            assert run.TOKEN_ENV not in env
    text = results.read_text(encoding="utf-8")
    assert "## npm" in text
    assert "## pypi" in text
    for path in [results, *output.iterdir()]:
        assert TOKEN not in path.read_text(encoding="utf-8")


@pytest.mark.respx(assert_all_called=False)
def test_interrupt_leaves_manifest_incomplete(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    _mock_proxy(respx_mock)
    calls = {"n": 0}

    def _interrupt(args: Sequence[str]) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        _write_fake_csv(args)

    with pytest.raises(KeyboardInterrupt):
        _bench(tmp_path, http, Recorder(on_locust=_interrupt))
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "incompleto"
    assert len(manifest["runs"]) == 2
    assert not (tmp_path / "latencia.md").exists()


@pytest.mark.respx(assert_all_called=False)
def test_resume_skips_runs_already_in_the_manifest(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    """Una matriz cortada a medias sigue donde quedó, sin repetir corridas ya medidas."""
    _mock_proxy(respx_mock)
    calls = {"n": 0}

    def _interrupt(args: Sequence[str]) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        _write_fake_csv(args)

    with pytest.raises(KeyboardInterrupt):
        _bench(tmp_path, http, Recorder(on_locust=_interrupt))
    first = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
    measured = {entry["prefix"] for entry in first["runs"]}

    recorder = Recorder(on_locust=_write_fake_csv)
    output, results = _bench(tmp_path, http, recorder, "--resume")

    resumed = {Path(call[call.index("--csv") + 1]).name for call in recorder.locust_calls}
    assert len(resumed) == 4
    assert not resumed & measured
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "completo"
    assert len(manifest["runs"]) == 6
    assert results.exists()


@pytest.mark.respx(assert_all_called=False)
def test_resume_rejects_runs_measured_with_another_configuration(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    """Reanudar con otra duración atribuiría la configuración nueva a datos viejos."""
    _mock_proxy(respx_mock)
    calls = {"n": 0}

    def _interrupt(args: Sequence[str]) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        _write_fake_csv(args)

    with pytest.raises(KeyboardInterrupt):
        _bench(tmp_path, http, Recorder(on_locust=_interrupt))
    with pytest.raises(RuntimeError, match="configuración"):
        _bench(tmp_path, http, Recorder(on_locust=_write_fake_csv), "--resume", "--duration", "30")


def test_resume_rejects_runs_measured_with_another_cache(
    tmp_path: Path, http: httpx.Client, respx_mock: respx.MockRouter
) -> None:
    """Cambiar la capacidad o el TTL de la caché entre ejecuciones mezclaría mediciones."""
    _mock_proxy(respx_mock)
    calls = {"n": 0}

    def _interrupt(args: Sequence[str]) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        _write_fake_csv(args)

    with pytest.raises(KeyboardInterrupt):
        _bench(tmp_path, http, Recorder(on_locust=_interrupt))
    smaller = dataclasses.replace(SETTINGS, cache_max_entries=1024)
    with pytest.raises(RuntimeError, match="configuración"):
        _bench(tmp_path, http, Recorder(settings=smaller, on_locust=_write_fake_csv), "--resume")


def test_manifest_records_the_measured_configuration(tmp_path: Path) -> None:
    args = _args(tmp_path)
    config = run.run_fingerprint(args, SETTINGS)
    assert config["container"] == dataclasses.asdict(SETTINGS)
    assert config["duration"] == 60
    assert config["target"] == PROXY
    assert config["stop_timeout"] == run.STOP_TIMEOUT_SECONDS
    assert len(str(config["lockfile_sha256"])) == 64


def test_resume_without_manifest_starts_from_scratch(tmp_path: Path) -> None:
    assert run.measured_runs(tmp_path) == set()


def test_resume_ignores_a_run_whose_csv_is_missing(tmp_path: Path) -> None:
    """Si falta el CSV de una corrida del manifiesto, se vuelve a medir."""
    (tmp_path / "manifest.json").write_text(
        json.dumps({"status": "incompleto", "runs": [{"prefix": "a"}, {"prefix": "b"}]}),
        encoding="utf-8",
    )
    (tmp_path / "a_stats.csv").write_text("x", encoding="utf-8")
    assert run.measured_runs(tmp_path) == {"a"}


def test_main_returns_nonzero_on_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def _interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(run, "run_bench", _interrupt)
    monkeypatch.setenv(run.TOKEN_ENV, TOKEN)
    assert run.main([]) == 130


# --- S49 · rutas desde la raíz del repo ---


def test_paths_do_not_depend_on_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert (run.ROOT / "pyproject.toml").is_file()
    assert run.LOCUSTFILE.is_absolute()
    assert run.LOCUSTFILE.parent == run.ROOT / "bench"
    assert parse_args([]).output_dir == run.ROOT / "docs" / "results" / "latencia"
    assert run.RESULTS_MD == run.ROOT / "docs" / "results" / "latencia.md"
