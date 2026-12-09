"""Entorno de la corrida para el informe: máquina, versiones, commit y RTT (RF-8).

Nunca falla: un dato que no se puede obtener queda como ``"no disponible"``.
"""

import os
import platform
import statistics
import subprocess  # nosec B404 - comandos fijos en lista, sin shell
import sys
import time
from collections.abc import Callable, Sequence

import httpx

UNAVAILABLE = "no disponible"
REGISTRIES = (
    "https://registry.npmjs.org/",
    "https://pypi.org/",
    "https://files.pythonhosted.org/",
)
COMMAND_TIMEOUT_SECONDS = 10.0
RTT_SAMPLES = 5


def command_output(args: Sequence[str]) -> str:
    """Salida de un comando, sin espacios sobrantes, o ``"no disponible"``."""
    try:
        completed = subprocess.run(  # noqa: S603  # nosec B603 - lista fija, sin shell
            list(args), capture_output=True, text=True, check=True, timeout=COMMAND_TIMEOUT_SECONDS
        )
    except (OSError, subprocess.SubprocessError):
        return UNAVAILABLE
    return completed.stdout.strip() or UNAVAILABLE


def git_commit() -> str:
    """Commit corto; ``+dirty`` si hay cambios sin commitear (no es reproducible)."""
    commit = command_output(["git", "rev-parse", "--short", "HEAD"])
    if commit == UNAVAILABLE:
        return commit
    dirty = command_output(["git", "status", "--porcelain"]) != UNAVAILABLE
    return f"{commit}+dirty" if dirty else commit


def rtt(
    url: str,
    client: httpx.Client,
    samples: int = RTT_SAMPLES,
    clock: Callable[[], float] = time.perf_counter,
) -> str:
    """Mediana de ``samples`` peticiones ``HEAD``; cualquier respuesta HTTP es un viaje completo."""
    times: list[float] = []
    for _ in range(samples):
        start = clock()
        try:
            client.head(url)
        except httpx.HTTPError:
            continue
        times.append((clock() - start) * 1000)
    if not times:
        return UNAVAILABLE
    return f"{statistics.median(times):.0f} ms ({len(times)}/{samples})"


def _docker_memory() -> str:
    raw = command_output(["docker", "info", "--format", "{{.MemTotal}}"])
    return f"{int(raw) / 2**30:.1f} GiB" if raw.isdigit() else raw


def collect(client: httpx.Client) -> dict[str, str]:
    """Todo lo que el informe declara sobre el entorno."""
    info = {
        "SO": platform.platform(),
        "CPU": f"{platform.processor() or platform.machine()} ({os.cpu_count()} núcleos)",
        "RAM (Docker)": _docker_memory(),
        "Python": platform.python_version(),
        "Docker": command_output(["docker", "--version"]),
        "Locust": command_output([sys.executable, "-m", "locust", "--version"]),
        "uv": command_output(["uv", "--version"]),
        "Commit": git_commit(),
    }
    for url in REGISTRIES:
        info[f"RTT {httpx.URL(url).host}"] = rtt(url, client)
    return info
