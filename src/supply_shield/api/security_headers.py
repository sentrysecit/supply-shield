"""Encabezados de seguridad en todas las respuestas (D1-4, ADR 0017).

Middleware ASGI puro y el más externo: también cubre el 500 no controlado. Solo
añade encabezados al ``http.response.start``; el cuerpo pasa sin tocar (ADR 0002).
"""

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
_ERROR_STATUS = 400


class SecurityHeadersMiddleware:
    """Añade los encabezados defensivos y ``Cache-Control: no-store`` a los errores."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _HEADERS.items():
                    headers[name] = value
                if message["status"] >= _ERROR_STATUS:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)
