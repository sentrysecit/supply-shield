"""Usuarios de Locust y evento ``install:<eco>`` (D1-5, área 6: S12, S30, S50, S53).

Locust aplica el *monkey-patch* de gevent al importarse (H7), así que nada de esto se
importa en el proceso de pytest: cada prueba corre un script en un subproceso.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]

PRELUDE = """
import argparse, json, sys, time
from locust import events
from locust.env import Environment
import locustfile
from scenarios import InstallResult
out = {}
"""


def _run(body: str) -> dict[str, Any]:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "bench")}
    env.pop("LOCUST_PROJECT_TOKEN", None)
    completed = subprocess.run(  # noqa: S603 - argumentos fijos, sin shell
        [sys.executable, "-c", PRELUDE + body + "\nprint(json.dumps(out))"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        env=env,
        cwd=ROOT,
    )
    result: dict[str, Any] = json.loads(completed.stdout.strip().splitlines()[-1])
    return result


def test_failed_install_never_feeds_percentiles() -> None:
    """S50 (H1): la instalación fallida va a otra fila y no toca n ni los percentiles."""
    out = _run(
        """
env = Environment(user_classes=[locustfile.NpmInstallUser], events=events)
env.create_local_runner()  # Las estadísticas escuchan los eventos a través del runner.
locustfile.report_install(env, "npm", InstallResult(ok=True, elapsed_ms=120.0, error=None))
locustfile.report_install(env, "npm", InstallResult(ok=False, elapsed_ms=5.0, error="x: HTTP 403"))
ok = env.stats.get("install:npm", "INSTALL")
failed = env.stats.get("install:npm:failed", "INSTALL")
out["ok"] = [ok.num_requests, ok.num_failures, ok.get_response_time_percentile(0.5)]
out["failed"] = [failed.num_requests, failed.num_failures]
"""
    )
    assert out["ok"] == [1, 0, 120]
    assert out["failed"] == [1, 1]


def test_fetch_follows_redirects_and_groups_names() -> None:
    """S12 y S53: redirecciones explícitas dentro del tiempo; nombre agrupado por paso."""
    out = _run(
        """
class Session:
    def __init__(self):
        self.calls = []
    def get(self, url, **kwargs):
        self.calls.append([url, kwargs])
        return "response"
session = Session()
fetch = locustfile.make_fetch(session)
out["result"] = fetch("https://registry.npmjs.org/lodash", "npm:metadata", {"Accept": "x"})
out["calls"] = session.calls
"""
    )
    assert out["result"] == "response"
    assert out["calls"] == [
        [
            "https://registry.npmjs.org/lodash",
            {"headers": {"Accept": "x"}, "name": "npm:metadata", "allow_redirects": True},
        ]
    ]


def test_one_shot_records_one_install_per_user_and_stops() -> None:
    """S30 (H2): en caché fría cada usuario instala una sola vez y Locust termina solo."""
    out = _run(
        """
calls = []
def fake_install(packages, fetch, proxy, token, **kwargs):
    calls.append([len(packages), proxy, token])
    return InstallResult(ok=True, elapsed_ms=5.0, error=None)
locustfile.scenarios.install = fake_install
options = argparse.Namespace(target="proxy", project_token="tok", one_shot=True)
env = Environment(
    user_classes=[locustfile.NpmInstallUser],
    events=events,
    host="http://localhost:8000",
    parsed_options=options,
)
runner = env.create_local_runner()
start = time.monotonic()
runner.start(3, spawn_rate=100)
runner.greenlet.join(timeout=15)
out["elapsed"] = time.monotonic() - start
out["installs"] = env.stats.get("install:npm", "INSTALL").num_requests
out["calls"] = calls
"""
    )
    assert out["installs"] == 3
    assert out["elapsed"] < 10
    npm_count = len(json.loads((ROOT / "bench" / "packages.json").read_text("utf-8"))["npm"])
    assert out["calls"] == [[npm_count, "http://localhost:8000", "tok"]] * 3


def test_install_that_raises_is_recorded_as_failed_and_one_shot_still_stops() -> None:
    """Una excepción inesperada no puede hacer desaparecer la instalación del informe."""
    out = _run(
        """
def broken_install(packages, fetch, proxy, token, **kwargs):
    raise TypeError("object of type 'NoneType' has no len()")
locustfile.scenarios.install = broken_install
options = argparse.Namespace(target="direct", project_token="", one_shot=True)
env = Environment(user_classes=[locustfile.NpmInstallUser], events=events,
                  host="https://registry.npmjs.org", parsed_options=options)
runner = env.create_local_runner()
start = time.monotonic()
runner.start(2, spawn_rate=100)
runner.greenlet.join(timeout=15)
out["elapsed"] = time.monotonic() - start
out["ok"] = env.stats.get("install:npm", "INSTALL").num_requests
out["failed"] = env.stats.get("install:npm:failed", "INSTALL").num_requests
"""
    )
    assert out["ok"] == 0
    assert out["failed"] == 2
    assert out["elapsed"] < 10


def test_install_cancelled_at_stop_is_recorded_as_failed() -> None:
    """Locust mata al usuario que sigue instalando al agotar --stop-timeout: cuenta como fallo."""
    out = _run(
        """
import gevent
def slow_install(packages, fetch, proxy, token, **kwargs):
    gevent.sleep(60)
locustfile.scenarios.install = slow_install
options = argparse.Namespace(target="direct", project_token="", one_shot=False)
env = Environment(user_classes=[locustfile.NpmInstallUser], events=events,
                  host="https://registry.npmjs.org", parsed_options=options)
runner = env.create_local_runner()
runner.start(3, spawn_rate=100)
gevent.sleep(1)
runner.quit()
out["ok"] = env.stats.get("install:npm", "INSTALL").num_requests
out["failed"] = env.stats.get("install:npm:failed", "INSTALL").num_requests
"""
    )
    assert out["ok"] == 0
    assert out["failed"] == 3


def test_direct_target_sends_no_token() -> None:
    """HU-1 cr1: con destino direct el usuario no pasa proxy ni token a ``install``."""
    out = _run(
        """
calls = []
def fake_install(packages, fetch, proxy, token, **kwargs):
    calls.append([proxy, token])
    return InstallResult(ok=True, elapsed_ms=5.0, error=None)
locustfile.scenarios.install = fake_install
options = argparse.Namespace(target="direct", project_token="tok", one_shot=True)
env = Environment(
    user_classes=[locustfile.PypiInstallUser],
    events=events,
    host="https://pypi.org",
    parsed_options=options,
)
runner = env.create_local_runner()
runner.start(1, spawn_rate=100)
runner.greenlet.join(timeout=15)
out["calls"] = calls
"""
    )
    assert out["calls"] == [[None, None]]
