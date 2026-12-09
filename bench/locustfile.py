"""Usuarios de Locust del bench de latencia (D1-5, RF-3): delgados sobre ``scenarios``.

Cada tarea instala el lockfile de un ecosistema y emite ``install:<eco>`` con la duración
total. Las instalaciones fallidas van a ``install:<eco>:failed`` para que no entren en los
percentiles (H1). Destino y token llegan por opciones de Locust (``--target``,
``LOCUST_PROJECT_TOKEN``), nunca escritos aquí.

Importar este módulo aplica el *monkey-patch* de gevent: no lo importes desde pytest (H7).
"""

import time
from pathlib import Path
from typing import Any, ClassVar

from locust import HttpUser, constant, events, task
from locust.argument_parser import LocustArgumentParser
from locust.env import Environment
from locust.exception import StopUser

import scenarios
from scenarios import Ecosystem, Fetch, InstallResult, Response, event_name, load_lockfile

LOCKFILE = load_lockfile(Path(__file__).with_name("packages.json"))
REQUEST_TYPE = "INSTALL"


class InstallFailedError(Exception):
    """Una instalación con un paso fallido; el mensaje nombra el paquete."""


@events.init_command_line_parser.add_listener  # type: ignore[untyped-decorator]  # EventHook de Locust sin tipos
def _add_arguments(parser: LocustArgumentParser) -> None:
    parser.add_argument("--target", choices=("direct", "proxy"), default="direct")
    parser.add_argument(
        "--project-token", env_var="LOCUST_PROJECT_TOKEN", default="", is_secret=True
    )
    parser.add_argument(
        "--one-shot",
        action="store_true",
        help="Cada usuario instala una sola vez (caché fría, H2) y Locust termina.",
    )


def make_fetch(session: Any) -> Fetch:
    """Adapta el cliente de Locust: redirecciones explícitas y nombre agrupado por paso."""

    def fetch(url: str, name: str, headers: dict[str, str]) -> Response:
        response: Response = session.get(url, headers=headers, name=name, allow_redirects=True)
        return response

    return fetch


def report_install(environment: Environment, ecosystem: Ecosystem, result: InstallResult) -> None:
    """Emite el evento de la instalación completa con su propio nombre según el resultado."""
    environment.events.request.fire(  # type: ignore[no-untyped-call]  # EventHook sin tipos
        request_type=REQUEST_TYPE,
        name=event_name(ecosystem, ok=result.ok),
        response_time=result.elapsed_ms,
        response_length=0,
        exception=None if result.ok else InstallFailedError(result.error),
        context={},
    )


class _InstallUser(HttpUser):
    """Instala el lockfile de un ecosistema una y otra vez, sin espera."""

    abstract = True
    ecosystem: ClassVar[Ecosystem]
    wait_time = constant(0)
    _finished: ClassVar[int] = 0

    @task
    def install_lockfile(self) -> None:
        """Una instalación completa: metadata y artefacto de cada paquete."""
        options = self.environment.parsed_options
        proxy = self.host if options.target == "proxy" else None
        token = options.project_token if proxy else None
        start = time.perf_counter()
        try:
            result = scenarios.install(
                LOCKFILE[self.ecosystem], make_fetch(self.client), proxy, token
            )
        except BaseException as error:
            # Incluye GreenletExit: Locust mata al usuario que agota --stop-timeout. Sin esto
            # la instalación más lenta desaparecería del informe en vez de contar como fallo.
            elapsed = (time.perf_counter() - start) * 1000
            failed = InstallResult(ok=False, elapsed_ms=elapsed, error=repr(error))
            report_install(self.environment, self.ecosystem, failed)
            if options.one_shot and isinstance(error, Exception):
                self._stop_after_one()
            raise
        report_install(self.environment, self.ecosystem, result)
        if options.one_shot:
            self._stop_after_one()

    def _stop_after_one(self) -> None:
        runner = self.environment.runner
        _InstallUser._finished += 1
        if runner is not None and _InstallUser._finished >= runner.target_user_count:
            runner.greenlet.spawn(runner.quit)  # Se cierra después de que este usuario pare.
        raise StopUser


class NpmInstallUser(_InstallUser):
    """Instalación npm: packument y tarball de cada paquete."""

    ecosystem = "npm"


class PypiInstallUser(_InstallUser):
    """Instalación PyPI: índice simple (JSON) y wheel de cada paquete."""

    ecosystem = "pypi"
