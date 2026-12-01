"""Id de petición y latencia de cada request HTTP."""

import time

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from supply_shield.logging import bind_request_id, clear_request_context
from supply_shield.metrics import ecosystem_for_path, observe_request


def _header(scope: Scope, name: bytes) -> str:
    headers = scope.get("headers")
    if not isinstance(headers, list):
        return ""
    for item in headers:
        if not isinstance(item, tuple):
            continue
        try:
            key, value = item
        except ValueError:
            continue
        if isinstance(key, bytes) and isinstance(value, bytes) and key.lower() == name:
            return value.decode("latin-1")
    return ""


def _route_label(scope: Scope) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str):
        return path
    return "unmatched"


class RequestIdMiddleware:
    """Pone un id en cada petición, lo devuelve y mide la latencia.

    El id viaja en el contexto de structlog, así que los logs de esa petición
    lo incluyen. Al terminar se limpia para no contaminar la siguiente.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = bind_request_id(_header(scope, b"x-request-id"))
        started = time.perf_counter()

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Request-Id"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            path = scope.get("path")
            observe_request(
                _route_label(scope),
                ecosystem_for_path(path if isinstance(path, str) else ""),
                time.perf_counter() - started,
            )
            clear_request_context()
