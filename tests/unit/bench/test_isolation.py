"""Aislamiento del bench respecto de la suite (D1-5: S54-S56, H7)."""

import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PYTHONPATH_DIRS = (ROOT / "scripts", ROOT / "eval" / "typosquatting", ROOT / "bench")


def test_bench_modules_do_not_import_gevent() -> None:
    """S54: los módulos que prueba pytest no arrastran Locust ni gevent."""
    script = (
        "import json, sys\n"
        "import scenarios, report, run, environment\n"
        "print(json.dumps(['gevent' in sys.modules, 'locust' in sys.modules]))"
    )
    completed = subprocess.run(  # noqa: S603 - argumentos fijos, sin shell
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": str(ROOT / "bench")},
        cwd=ROOT,
    )
    assert json.loads(completed.stdout) == [False, False]


def test_pytest_process_is_not_monkey_patched() -> None:
    """S54: ninguna prueba importó Locust en este proceso."""
    assert "gevent" not in sys.modules
    assert "locustfile" not in sys.modules


def test_module_names_do_not_collide() -> None:
    """S55: ``scripts/``, ``eval/typosquatting/`` y ``bench/`` comparten ``pythonpath``."""
    names = [path.stem for folder in PYTHONPATH_DIRS for path in folder.glob("*.py")]
    assert len(names) == len(set(names)), sorted(names)
    assert not set(names) & sys.stdlib_module_names
    for folder in PYTHONPATH_DIRS:
        for path in folder.glob("*.py"):
            if path.stem == "locustfile":
                continue  # Importarlo aplicaría el monkey-patch de gevent.
            spec = importlib.util.find_spec(path.stem)
            assert spec is not None, path.stem
            assert spec.origin is not None
            assert Path(spec.origin).resolve() == path.resolve(), path.stem


def test_network_sentinel_blocks_sockets() -> None:
    """S56: el fixture ``autouse`` impide cualquier conexión."""
    with pytest.raises(AssertionError, match="sockets"):
        socket.create_connection(("example.com", 80))
