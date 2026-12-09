"""Fixtures del bench (D1-5): las pruebas unitarias no usan red ni Docker."""

import socket
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """S56: abrir una conexión de red hace fallar la prueba."""

    def _blocked(*_args: object, **_kwargs: object) -> None:
        msg = "las pruebas unitarias del bench no pueden abrir sockets"
        raise AssertionError(msg)

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


@pytest.fixture
def fixtures() -> Path:
    """Carpeta con los archivos de prueba del bench."""
    return FIXTURES
