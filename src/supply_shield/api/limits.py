"""Límites de tamaño y de tiempo de cada petición entrante (D1-4, ADR 0017).

Middleware ASGI puro (no ``BaseHTTPMiddleware``, que rompe el streaming): no conoce
ecosistemas ni toca el cuerpo de las respuestas.

- Tamaño: 413 si el cuerpo pasa ``max_request_bytes``, declarado o en streaming; 400
  si ``Content-Length`` está duplicado, no es un entero o viene con ``Transfer-Encoding``.
- Tiempo: ``timeout_seconds`` vale hasta que empieza la respuesta; al vencer, 504. Una
  respuesta ya empezada dura como mucho ``response_max_seconds``, y cada trozo debe
  aceptarlo el cliente en ``write_timeout_seconds``: un cliente que deja de leer no
  retiene la conexión upstream. Si vence con la respuesta ya empezada, el
  ``TimeoutError`` se relanza a propósito: ya no se puede enviar otro status, así que
  ``ServerErrorMiddleware`` no arma un 500, el servidor corta la conexión, el cliente
  ve un cuerpo incompleto y la respuesta del artefacto cierra el upstream.
"""

import asyncio

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from supply_shield.metrics import record_rejection

_BAD_REQUEST = 400
_TOO_LARGE = 413
_GATEWAY_TIMEOUT = 504
# Más dígitos que esto ya pasa cualquier límite (y ``int`` no tiene que parsearlo).
_MAX_LENGTH_DIGITS = 18


class _BodyTooLargeError(HTTPException):
    """El cuerpo en streaming pasó el límite; es un ``HTTPException`` para que la app
    responda 413 aunque lo atrape antes que este middleware."""

    def __init__(self) -> None:
        super().__init__(status_code=_TOO_LARGE, detail="request body too large")


class ResponseStalledError(RuntimeError):
    """El cliente no aceptó un trozo de la respuesta a tiempo; el servidor corta.

    No es ``TimeoutError``: Starlette convierte todo ``OSError`` del envío en
    ``ClientDisconnect`` y el corte no llegaría a la métrica.
    """


async def _reply(scope: Scope, receive: Receive, send: Send, status: int, error: str) -> None:
    """Responde un error JSON fijo, sin eco de la entrada."""
    await JSONResponse({"error": error}, status_code=status)(scope, receive, send)


class RequestLimitsMiddleware:
    """Aplica el tamaño máximo del cuerpo y el tiempo total hasta la respuesta."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_request_bytes: int,
        timeout_seconds: float,
        write_timeout_seconds: float = 30.0,
        response_max_seconds: float = 3600.0,
    ) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes
        self.timeout_seconds = timeout_seconds
        self.write_timeout_seconds = write_timeout_seconds
        self.response_max_seconds = response_max_seconds

    def _check_headers(self, scope: Scope) -> tuple[int, str] | None:
        """Error a responder por las cabeceras de longitud, o ``None`` si son válidas."""
        headers: list[tuple[bytes, bytes]] = scope.get("headers", [])
        lengths = [value for name, value in headers if name.lower() == b"content-length"]
        chunked = any(name.lower() == b"transfer-encoding" for name, _ in headers)
        if not lengths:
            return None
        if len(lengths) > 1 or chunked or not lengths[0].isdigit():
            return _BAD_REQUEST, "invalid content-length"
        length = lengths[0]
        if len(length) > _MAX_LENGTH_DIGITS or int(length) > self.max_request_bytes:
            record_rejection("too_large")
            return _TOO_LARGE, "request body too large"
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if (error := self._check_headers(scope)) is not None:
            await _reply(scope, receive, send, *error)
            return

        received = 0
        started = False
        deadline = asyncio.timeout(self.timeout_seconds)

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_request_bytes:
                    record_rejection("too_large")
                    raise _BodyTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                deadline.reschedule(asyncio.get_running_loop().time() + self.response_max_seconds)
                await send(message)
                return
            try:
                async with asyncio.timeout(self.write_timeout_seconds):
                    await send(message)
            except TimeoutError as error:
                raise ResponseStalledError from error

        try:
            async with deadline:
                await self.app(scope, limited_receive, tracking_send)
        except TimeoutError:
            if started:
                # Corte del stream, no un error a responder: ver el docstring del módulo.
                record_rejection("timeout")
                raise
            if not deadline.expired():
                raise
            record_rejection("timeout")
            await _reply(scope, receive, send, _GATEWAY_TIMEOUT, "request timed out")
        except ResponseStalledError:
            record_rejection("timeout")
            raise
        except _BodyTooLargeError:
            if started:
                raise
            await _reply(scope, receive, send, _TOO_LARGE, "request body too large")
